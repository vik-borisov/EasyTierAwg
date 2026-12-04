/* nDPI 4.2, one classifier process per isolated lab trial. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <linux/netfilter.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <ndpi_api.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define RULE "ndpi-4.2-quic-dpi-v1"
#define MAX_FLOWS 256
struct endpoint { uint32_t ip; uint16_t port; };
struct flow_entry { struct endpoint a, b; struct ndpi_flow_struct *state; };
static struct flow_entry entries[MAX_FLOWS];
static size_t used;
static struct ndpi_detection_module_struct *module;
static FILE *events;
static int enforce;
static volatile sig_atomic_t stopped;

static void stop(int unused) { (void)unused; stopped = 1; }

static unsigned long long clock_ns(clockid_t which) {
    struct timespec t;
    if (clock_gettime(which, &t) < 0) { perror("clock_gettime"); exit(2); }
    return (unsigned long long)t.tv_sec * 1000000000ULL + t.tv_nsec;
}

static int equal(struct endpoint a, struct endpoint b) { return a.ip == b.ip && a.port == b.port; }

static struct ndpi_flow_struct *lookup(struct endpoint src, struct endpoint dst) {
    for (size_t i = 0; i < used; i++) {
        struct flow_entry *e = &entries[i];
        if ((equal(e->a, src) && equal(e->b, dst)) || (equal(e->a, dst) && equal(e->b, src)))
            return e->state;
    }
    if (used == MAX_FLOWS) return NULL;
    struct ndpi_flow_struct *f = ndpi_calloc(1, ndpi_detection_get_sizeof_ndpi_flow_struct());
    if (f) entries[used++] = (struct flow_entry){src, dst, f};
    return f;
}

static unsigned get16(const unsigned char *p) { return ((unsigned)p[0] << 8) | p[1]; }

static void json_string(FILE *out, const char *s) {
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\') fputc('\\', out);
        if (*p < 32) fprintf(out, "\\u%04x", (unsigned)*p); else fputc(*p, out);
    }
    fputc('"', out);
}

/* Only complete IPv4 UDP packets are accepted by the lab evidence contract. */
static int classify(struct nfq_q_handle *queue, struct nfgenmsg *msg, struct nfq_data *data, void *arg) {
    (void)msg; (void)arg;
    struct nfqnl_msg_packet_hdr *hdr = nfq_get_msg_packet_hdr(data);
    unsigned char *ip = NULL;
    int n = nfq_get_payload(data, &ip);
    const unsigned long long mono = clock_ns(CLOCK_MONOTONIC), real = clock_ns(CLOCK_REALTIME);
    if (!hdr || n < 28 || (ip[0] >> 4) != 4 || ip[9] != 17 || get16(ip+2) != (unsigned)n ||
        (get16(ip+6) & 0x3fff)) return -1;
    unsigned ihl = (ip[0] & 15u) * 4;
    if (ihl < 20 || ihl + 8 > (unsigned)n || get16(ip+ihl+4) != (unsigned)n-ihl) return -1;
    struct endpoint src = {.port = get16(ip+ihl)}, dst = {.port = get16(ip+ihl+2)};
    memcpy(&src.ip, ip+12, 4); memcpy(&dst.ip, ip+16, 4);
    struct ndpi_flow_struct *flow = lookup(src, dst);
    if (!flow) return -1;
    ndpi_protocol proto = ndpi_detection_process_packet(module, flow, ip, (uint16_t)n, mono/1000000);
    ndpi_confidence_t confidence = flow->confidence;
    int matched = (proto.app_protocol == NDPI_PROTOCOL_QUIC || proto.master_protocol == NDPI_PROTOCOL_QUIC)
                  && confidence == NDPI_CONFIDENCE_DPI;
    uint32_t id = ntohl(hdr->packet_id);
    int drop = matched && enforce;
    if (nfq_set_verdict(queue, id, drop ? NF_DROP : NF_ACCEPT, 0, NULL) < 0) return -1;
    const unsigned long long verdict_time = clock_ns(CLOCK_MONOTONIC);
    unsigned char digest[SHA256_DIGEST_LENGTH], encoded[4*((65535+2)/3)+1];
    if (!SHA256(ip, (size_t)n, digest) || EVP_EncodeBlock(encoded, ip, n) < 0) return -1;
    char a[INET_ADDRSTRLEN], b[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &src.ip, a, sizeof(a)) || !inet_ntop(AF_INET, &dst.ip, b, sizeof(b))) return -1;

    fprintf(events, "{\"queue\":1,\"packet_id\":%u,\"realtime_ns\":%llu,\"mono_ns\":%llu,\"verdict_mono_ns\":%llu,"
            "\"src_ip\":\"%s\",\"dest_ip\":\"%s\",\"src_port\":%u,\"dest_port\":%u,\"proto\":\"UDP\","
            "\"engine\":\"nDPI\",\"rule_id\":\"" RULE "\",\"arm\":\"%s\",\"engine_version\":",
            id, real, mono, verdict_time, a, b, (unsigned)src.port, (unsigned)dst.port, enforce?"on":"off");
    json_string(events, ndpi_revision());
    fputs(",\"master_protocol\":", events); json_string(events, ndpi_get_proto_name(module, proto.master_protocol));
    fputs(",\"app_protocol\":", events); json_string(events, ndpi_get_proto_name(module, proto.app_protocol));
    fputs(",\"confidence\":", events); json_string(events, ndpi_confidence_get_name(confidence));
    fprintf(events, ",\"confidence_id\":%u,\"matched\":%s,\"verdict\":\"%s\",\"packet_sha256\":\"",
            (unsigned)confidence, matched?"true":"false", drop?"drop":"accept");
    for (unsigned i=0; i<sizeof(digest); i++) fprintf(events, "%02x", (unsigned)digest[i]);
    fprintf(events, "\",\"packet\":\"%s\"}\n", encoded);
    return ferror(events) ? -1 : 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--version")) { puts(ndpi_revision()); return 0; }
    if (argc == 2 && !strcmp(argv[1], "--library")) {
        Dl_info info;
        char path[PATH_MAX];
        if (!dladdr((void *)ndpi_revision, &info) || !realpath(info.dli_fname, path)) return 1;
        puts(path); return 0;
    }
    if (argc != 7 || strcmp(argv[1], "--queue") || strcmp(argv[2], "1") || strcmp(argv[3], "--arm") ||
        (strcmp(argv[4], "on") && strcmp(argv[4], "off")) || strcmp(argv[5], "--output")) {
        fprintf(stderr, "usage: dpi-quic-nfq --queue 1 --arm off|on --output NEW_JSONL\n"); return 2;
    }
    enforce = !strcmp(argv[4], "on");
    events = fopen(argv[6], "wx");
    if (!events) { perror("open output"); return 2; }
    module = ndpi_init_detection_module(ndpi_no_prefs);
    if (!module) return 2;
    NDPI_PROTOCOL_BITMASK protocols;
    NDPI_BITMASK_SET_ALL(protocols);
    ndpi_set_protocol_detection_bitmask2(module, &protocols);
    ndpi_finalize_initialization(module);
    struct nfq_handle *handle = nfq_open();
    if (!handle || nfq_bind_pf(handle, AF_INET) < 0) { perror("bind nfqueue"); return 2; }
    struct nfq_q_handle *q = nfq_create_queue(handle, 1, classify, NULL);
    if (!q || nfq_set_mode(q, NFQNL_COPY_PACKET, 65535) < 0 || nfq_set_queue_maxlen(q, 4096) < 0) {
        perror("configure queue"); return 2;
    }
    int fd = nfq_fd(handle), buffer_size = 4*1024*1024;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer_size, sizeof(buffer_size)) < 0) return 2;
    struct sigaction action = {.sa_handler = stop};
    sigemptyset(&action.sa_mask);
    sigaction(SIGTERM, &action, NULL); sigaction(SIGINT, &action, NULL);
    int status = 0;
    char buf[128*1024] __attribute__((aligned(8)));
    while (!stopped) {
        ssize_t size = recv(fd, buf, sizeof(buf), MSG_TRUNC);
        if (size < 0 && errno == EINTR) continue;
        if (size <= 0 || size > (ssize_t)sizeof(buf) || nfq_handle_packet(handle, buf, (int)size) < 0) {
            fprintf(stderr, "incomplete netlink receive or classifier error: %s\n", strerror(errno));
            status = 2; break;
        }
    }
    nfq_destroy_queue(q); nfq_close(handle);
    if (fclose(events) != 0) status = 2;
    for (size_t i=0; i<used; i++) ndpi_free_flow(entries[i].state);
    ndpi_exit_detection_module(module);
    return status;
}
