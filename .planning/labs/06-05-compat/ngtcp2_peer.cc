#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_gnutls.h>

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;
using Clock = std::chrono::steady_clock;
constexpr std::size_t payload_size = 65536;
constexpr std::size_t early_payload_size = 32;
constexpr std::size_t packet_size = 1200;
constexpr uint8_t marker = 0xff;
constexpr uint8_t receipt = 1;
constexpr auto alpn = "quinn-phase06";
constexpr auto timeout = 12 * NGTCP2_SECONDS;

void check_quic(int result, const char *operation) {
    if (result != 0) {
        throw std::runtime_error(std::string(operation) + ": " + ngtcp2_strerror(result));
    }
}

void check_tls(int result, const char *operation) {
    if (result < 0) {
        throw std::runtime_error(std::string(operation) + ": " + gnutls_strerror(result));
    }
}

void check_sys(bool ok, const char *operation) {
    if (!ok) {
        throw std::runtime_error(std::string(operation) + ": " + std::strerror(errno));
    }
}

ngtcp2_tstamp now() {
    return static_cast<ngtcp2_tstamp>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch())
            .count());
}

std::string_view environment(const char *name) {
    const char *value = std::getenv(name);
    return value ? std::string_view(value) : std::string_view{};
}

uint32_t parse_version(std::string_view text) {
    if (text == "1" || text == "default") return NGTCP2_PROTO_VER_V1;
    if (text == "2") return NGTCP2_PROTO_VER_V2;
    throw std::runtime_error("expected QUIC version 1 or 2");
}

std::vector<uint32_t> parse_versions(std::string_view list) {
    std::vector<uint32_t> versions;
    for (;;) {
        auto delimiter = list.find(',');
        auto version = parse_version(list.substr(0, delimiter));
        if (std::find(versions.begin(), versions.end(), version) != versions.end()) {
            throw std::runtime_error("duplicate QUIC version");
        }
        versions.push_back(version);
        if (delimiter == std::string_view::npos) return versions;
        list.remove_prefix(delimiter + 1);
    }
}

bool parse_flag(std::string_view text) {
    if (text == "yes") return true;
    if (text == "no") return false;
    throw std::runtime_error("expected yes or no");
}

std::string hex(const uint8_t *bytes, std::size_t count) {
    constexpr auto digits = "0123456789abcdef";
    std::string out(count * 2, '0');
    for (std::size_t i = 0; i < count; ++i) {
        out[2 * i] = digits[bytes[i] >> 4];
        out[2 * i + 1] = digits[bytes[i] & 15];
    }
    return out;
}

std::string cid_hex(const ngtcp2_cid &cid) {
    return hex(cid.data, cid.datalen);
}

sockaddr_in loopback(uint16_t port) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return address;
}

ngtcp2_addr quic_address(sockaddr_in &address) {
    return {reinterpret_cast<sockaddr *>(&address), sizeof(address)};
}

ngtcp2_cid new_cid() {
    ngtcp2_cid cid{};
    cid.datalen = 12;
    check_tls(gnutls_rnd(GNUTLS_RND_RANDOM, cid.data, cid.datalen), "random CID");
    return cid;
}

Bytes read_state(const std::filesystem::path &path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("cannot read " + path.string());
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

void write_state(const std::filesystem::path &path, const uint8_t *data, std::size_t size) {
    std::ofstream file(path, std::ios::binary);
    file.write(reinterpret_cast<const char *>(data), static_cast<std::streamsize>(size));
    file.close();
    if (!file) throw std::runtime_error("cannot write " + path.string());
}

enum class SessionMode { none, seed, resume };

struct Peer {
    bool server;
    bool retry;
    bool key_update;
    uint32_t first_version;
    std::vector<uint32_t> supported;
    std::vector<uint32_t> available;
    std::filesystem::path cert_dir;
    std::filesystem::path session_dir;
    SessionMode session_mode = SessionMode::none;

    int socket = -1;
    sockaddr_in local{};
    sockaddr_in remote{};
    ngtcp2_conn *conn = nullptr;
    gnutls_session_t tls = nullptr;
    gnutls_certificate_credentials_t credentials = nullptr;
    gnutls_anti_replay_t anti_replay = nullptr;
    ngtcp2_crypto_conn_ref conn_ref{};
    std::ofstream key_log;
    std::ofstream qlog;
    std::set<Bytes> replay_cache;
    std::array<uint8_t, 32> retry_secret{};

    int64_t stream = -1;
    Bytes outgoing;
    std::size_t sent = 0;
    std::size_t send_limit = 0;
    std::size_t received = 0;
    bool send_finished = false;
    bool handshake_finished = false;
    bool early_requested = false;
    bool early_received = false;
    bool ticket_saved = false;
    bool pass = false;
    bool closed = false;
    unsigned attempts = 0;
    uint32_t fallback_version = 0;

    Peer(bool server_role, bool force_retry, bool exchange_marker, uint32_t initial,
         std::vector<uint32_t> preference, std::vector<uint32_t> offerings,
         std::filesystem::path certificate)
        : server(server_role), retry(force_retry), key_update(exchange_marker),
          first_version(initial), supported(std::move(preference)),
          available(std::move(offerings)), cert_dir(std::move(certificate)) {}

    ~Peer() {
        reset_connection();
        if (anti_replay) gnutls_anti_replay_deinit(anti_replay);
        if (credentials) gnutls_certificate_free_credentials(credentials);
        if (socket >= 0) close(socket);
    }

    void reset_connection() {
        if (conn) ngtcp2_conn_del(conn);
        conn = nullptr;
        if (tls) gnutls_deinit(tls);
        tls = nullptr;
    }

    ngtcp2_path path() {
        return {quic_address(local), quic_address(remote), nullptr};
    }

    void prepare(uint16_t relay_port) {
        auto session_setting = environment("NGTCP2_SESSION_MODE");
        if (session_setting == "seed") session_mode = SessionMode::seed;
        else if (session_setting == "resume") session_mode = SessionMode::resume;
        else if (!session_setting.empty()) throw std::runtime_error("unknown session mode");
        if (session_mode != SessionMode::none) {
            session_dir = environment("NGTCP2_SESSION_DIR");
            if (session_dir.empty() || !std::filesystem::is_directory(session_dir)) {
                throw std::runtime_error("NGTCP2_SESSION_DIR must name an existing directory");
            }
        }
        if (auto name = environment("SSLKEYLOGFILE"); !name.empty()) {
            key_log.open(std::filesystem::path(name), std::ios::app);
            if (!key_log) throw std::runtime_error("cannot open SSLKEYLOGFILE");
        }
        if (auto name = environment("QLOGFILE"); !name.empty()) {
            qlog.open(std::filesystem::path(name), std::ios::binary);
            if (!qlog) throw std::runtime_error("cannot open QLOGFILE");
        }

        socket = ::socket(AF_INET, SOCK_DGRAM, 0);
        check_sys(socket >= 0, "socket");
        local = loopback(0);
        check_sys(bind(socket, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0, "bind");
        socklen_t local_length = sizeof(local);
        check_sys(getsockname(socket, reinterpret_cast<sockaddr *>(&local), &local_length) == 0,
                  "getsockname");
        if (server) {
            check_tls(gnutls_rnd(GNUTLS_RND_RANDOM, retry_secret.data(), retry_secret.size()),
                      "random Retry secret");
        } else {
            remote = loopback(relay_port);
        }

        check_tls(gnutls_certificate_allocate_credentials(&credentials), "certificate credentials");
        auto cert = cert_dir / "cert.pem";
        if (server) {
            auto key = cert_dir / "key.pem";
            check_tls(gnutls_certificate_set_x509_key_file(credentials, cert.c_str(), key.c_str(),
                                                         GNUTLS_X509_FMT_PEM), "server certificate");
        } else {
            auto count = gnutls_certificate_set_x509_trust_file(credentials, cert.c_str(),
                                                               GNUTLS_X509_FMT_PEM);
            check_tls(count, "client trust");
            if (count == 0) throw std::runtime_error("empty client trust");
        }

        if (key_update) outgoing.push_back(marker);
        for (std::size_t i = 0; i < payload_size; ++i) {
            outgoing.push_back(static_cast<uint8_t>(i) ^ (server ? 0xff : 0));
        }
        if (!server) outgoing.push_back(receipt);
        if (!server) send_limit = key_update ? 1 : payload_size;
    }

    std::filesystem::path state_file(const char *name, uint32_t version) const {
        return session_dir / (std::string(name) + (version == NGTCP2_PROTO_VER_V1 ? "-v1" : "-v2"));
    }

    void configure_ticket_key(uint32_t version) {
        auto file = state_file("server-ticket-key", version);
        if (session_mode == SessionMode::seed) {
            gnutls_datum_t key{};
            check_tls(gnutls_session_ticket_key_generate(&key), "generate ticket key");
            Bytes saved(key.data, key.data + key.size);
            gnutls_free(key.data);
            write_state(file, saved.data(), saved.size());
        }
        auto key = read_state(file);
        auto datum = gnutls_datum_t{key.data(), static_cast<unsigned>(key.size())};
        check_tls(gnutls_session_ticket_enable_server(tls, &datum), "enable server tickets");

        check_tls(gnutls_anti_replay_init(&anti_replay), "enable anti-replay");
        gnutls_anti_replay_set_ptr(anti_replay, this);
        gnutls_anti_replay_set_add_function(
            anti_replay, [](void *user, time_t, const gnutls_datum_t *key,
                            const gnutls_datum_t *) {
                try {
                    auto &peer = *static_cast<Peer *>(user);
                    return peer.replay_cache.emplace(key->data, key->data + key->size).second
                        ? 0 : GNUTLS_E_DB_ENTRY_EXISTS;
                } catch (...) {
                    return GNUTLS_E_DB_ERROR;
                }
            });
        gnutls_anti_replay_enable(tls, anti_replay);
        check_tls(gnutls_record_set_max_early_data_size(tls, UINT32_MAX), "enable early data");
    }

    void configure_tls(uint32_t version) {
        unsigned flags = server ? GNUTLS_SERVER | GNUTLS_NO_AUTO_SEND_TICKET : GNUTLS_CLIENT;
        if (session_mode != SessionMode::none) flags |= GNUTLS_ENABLE_EARLY_DATA;
        flags |= GNUTLS_NO_END_OF_EARLY_DATA;
        bool force_hrr = environment("NGTCP2_FORCE_HRR") == "yes";
        if (force_hrr && !server) flags |= GNUTLS_KEY_SHARE_TOP;
        check_tls(gnutls_init(&tls, flags), "TLS init");
        const char *priority = force_hrr && !server
            ? "NORMAL:-VERS-ALL:+VERS-TLS1.3:-CIPHER-ALL:+AES-128-GCM:-GROUP-ALL:+GROUP-SECP256R1:+GROUP-X25519:%DISABLE_TLS13_COMPAT_MODE"
            : "NORMAL:-VERS-ALL:+VERS-TLS1.3:-CIPHER-ALL:+AES-128-GCM:-GROUP-ALL:+GROUP-X25519:%DISABLE_TLS13_COMPAT_MODE";
        check_tls(gnutls_priority_set_direct(tls, priority, nullptr), "TLS priorities");
        check_tls(gnutls_credentials_set(tls, GNUTLS_CRD_CERTIFICATE, credentials), "TLS credentials");
        auto protocol = gnutls_datum_t{
            reinterpret_cast<unsigned char *>(const_cast<char *>(alpn)),
            static_cast<unsigned>(std::strlen(alpn))
        };
        check_tls(gnutls_alpn_set_protocols(tls, &protocol, 1, GNUTLS_ALPN_MANDATORY), "ALPN");

        conn_ref.get_conn = [](ngtcp2_crypto_conn_ref *ref) {
            return static_cast<Peer *>(ref->user_data)->conn;
        };
        conn_ref.user_data = this;
        gnutls_session_set_ptr(tls, &conn_ref);
        auto configured = server ? ngtcp2_crypto_gnutls_configure_server_session(tls)
                                 : ngtcp2_crypto_gnutls_configure_client_session(tls);
        if (configured != 0) throw std::runtime_error("configure ngtcp2 GnuTLS");

        if (key_log.is_open()) gnutls_session_set_keylog_function(tls, write_key);
        gnutls_handshake_set_hook_function(tls, GNUTLS_HANDSHAKE_ANY, GNUTLS_HOOK_POST, tls_message);
        ngtcp2_conn_set_tls_native_handle(conn, tls);

        if (server) {
            if (session_mode != SessionMode::none) configure_ticket_key(version);
        } else {
            check_tls(gnutls_server_name_set(tls, GNUTLS_NAME_DNS, "localhost", 9), "SNI");
            gnutls_session_set_verify_cert(tls, "localhost", 0);
            if (session_mode == SessionMode::resume) {
                auto session = read_state(state_file("client-session", version));
                auto params = read_state(state_file("client-params", version));
                check_tls(gnutls_session_set_data(tls, session.data(), session.size()), "resume TLS");
                check_quic(ngtcp2_conn_decode_and_set_0rtt_transport_params(
                               conn, params.data(), params.size()), "restore 0-RTT transport parameters");
                early_requested = true;
                send_limit = std::min(send_limit, early_payload_size);
            }
        }
    }

    static Peer &tls_peer(gnutls_session_t session) {
        auto *ref = static_cast<ngtcp2_crypto_conn_ref *>(gnutls_session_get_ptr(session));
        return *static_cast<Peer *>(ref->user_data);
    }

    static int write_key(gnutls_session_t session, const char *label, const gnutls_datum_t *secret) {
        auto &peer = tls_peer(session);
        gnutls_datum_t client_random{}, server_random{};
        gnutls_session_get_random(session, &client_random, &server_random);
        peer.key_log << label << ' ' << hex(client_random.data, client_random.size)
                     << ' ' << hex(secret->data, secret->size) << '\n' << std::flush;
        return peer.key_log ? 0 : -1;
    }

    static int tls_message(gnutls_session_t session, unsigned message, unsigned,
                           unsigned incoming, const gnutls_datum_t *) {
        auto &peer = tls_peer(session);
        if (message == GNUTLS_HANDSHAKE_CLIENT_HELLO || message == GNUTLS_HANDSHAKE_SERVER_HELLO ||
            message == GNUTLS_HANDSHAKE_HELLO_RETRY_REQUEST || message == GNUTLS_HANDSHAKE_FINISHED) {
            const char *name = message == GNUTLS_HANDSHAKE_CLIENT_HELLO ? "client_hello"
                : message == GNUTLS_HANDSHAKE_SERVER_HELLO ? "server_hello"
                : message == GNUTLS_HANDSHAKE_HELLO_RETRY_REQUEST ? "hello_retry_request" : "finished";
            std::cout << "TLS " << (incoming ? "RX " : "TX ") << name << '\n';
        }
        if (peer.server || !incoming || message != GNUTLS_HANDSHAKE_NEW_SESSION_TICKET ||
            peer.session_mode == SessionMode::none) return 0;
        try {
            auto version = ngtcp2_conn_get_negotiated_version2(peer.conn);
            if (version == 0) return -1;
            gnutls_datum_t encoded{};
            check_tls(gnutls_session_get_data2(session, &encoded), "save TLS session");
            Bytes saved(encoded.data, encoded.data + encoded.size);
            gnutls_free(encoded.data);
            std::array<uint8_t, 1024> parameters{};
            auto length = ngtcp2_conn_encode_0rtt_transport_params2(peer.conn, parameters.data(),
                                                                  parameters.size());
            if (length < 0) check_quic(static_cast<int>(length), "save 0-RTT parameters");
            write_state(peer.state_file("client-session", version), saved.data(), saved.size());
            write_state(peer.state_file("client-params", version), parameters.data(),
                        static_cast<std::size_t>(length));
            peer.ticket_saved = true;
            std::cout << "TICKET " << version << '\n';
            return 0;
        } catch (const std::exception &error) {
            std::cerr << error.what() << '\n';
            return -1;
        }
    }

    static int handshake_done(ngtcp2_conn *conn, void *user) {
        auto &peer = *static_cast<Peer *>(user);
        auto initial = ngtcp2_conn_get_client_chosen_version2(conn);
        auto negotiated = ngtcp2_conn_get_negotiated_version2(conn);
        if (negotiated == 0) negotiated = initial;
        auto early = (gnutls_session_get_flags(peer.tls) & GNUTLS_SFLAGS_EARLY_DATA) != 0;
        peer.handshake_finished = true;
        std::cout << "HANDSHAKE " << initial << ' ' << negotiated << " resumed="
                  << gnutls_session_is_resumed(peer.tls) << " early=" << early << '\n';
        if (!peer.server && peer.early_requested) {
            if (!early) {
                auto result = ngtcp2_conn_tls_early_data_rejected(conn);
                if (result != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
                peer.early_requested = false;
                peer.stream = -1;
                peer.sent = 0;
                peer.send_finished = false;
            }
            if (!peer.key_update) peer.send_limit = payload_size;
        }
        if (peer.server && peer.session_mode == SessionMode::seed) {
            if (negotiated != initial || gnutls_session_ticket_send(peer.tls, 1, 0) < 0) {
                std::cerr << "seed must issue a ticket on a direct connection\n";
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
        }
        return 0;
    }

    static int stream_data(ngtcp2_conn *, uint32_t flags, int64_t id, uint64_t offset,
                           const uint8_t *data, std::size_t count, void *user, void *) {
        auto &peer = *static_cast<Peer *>(user);
        auto key_bytes = static_cast<std::size_t>(peer.key_update);
        auto full_payload = key_bytes + payload_size;
        auto expected_size = full_payload + static_cast<std::size_t>(peer.server);
        if (peer.server && peer.stream == -1) peer.stream = id;
        if (peer.stream != id || offset != peer.received || count > expected_size - peer.received) {
            std::cerr << "unexpected stream or offset\n";
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        if (!peer.early_received && (flags & NGTCP2_STREAM_DATA_FLAG_0RTT)) {
            peer.early_received = true;
            std::cout << "EARLY received " << count << '\n';
        }
        for (std::size_t i = 0; i < count; ++i) {
            auto position = peer.received + i;
            uint8_t expected = receipt;
            if (peer.key_update && position == 0) expected = marker;
            else if (position < full_payload) {
                expected = static_cast<uint8_t>(position - key_bytes) ^ (peer.server ? 0 : 0xff);
            }
            if (data[i] != expected) {
                std::cerr << "unexpected stream byte at " << position << '\n';
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
        }
        peer.received += count;
        if (peer.key_update && peer.received >= 1) {
            peer.send_limit = std::max(peer.send_limit, peer.server ? std::size_t{1} : full_payload);
        }
        if (peer.received >= full_payload) peer.send_limit = peer.outgoing.size();
        if ((flags & NGTCP2_STREAM_DATA_FLAG_FIN) && peer.received != expected_size) {
            std::cerr << "premature stream FIN\n";
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        return 0;
    }

    static ngtcp2_callbacks callbacks() {
        ngtcp2_callbacks out{};
        out.client_initial = ngtcp2_crypto_client_initial_cb;
        out.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
        out.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
        out.handshake_completed = handshake_done;
        out.encrypt = ngtcp2_crypto_encrypt_cb;
        out.decrypt = ngtcp2_crypto_decrypt_cb;
        out.hp_mask = ngtcp2_crypto_hp_mask_cb;
        out.recv_stream_data = stream_data;
        out.recv_retry = [](ngtcp2_conn *conn, const ngtcp2_pkt_hd *header, void *user) {
            auto result = ngtcp2_crypto_recv_retry_cb(conn, header, user);
            if (result == 0) std::cout << "RETRY RX " << header->version << ' ' << cid_hex(header->scid) << '\n';
            return result;
        };
        out.recv_version_negotiation = [](ngtcp2_conn *, const ngtcp2_pkt_hd *,
                                          const uint32_t *versions, std::size_t count, void *user) {
            auto &peer = *static_cast<Peer *>(user);
            peer.fallback_version = ngtcp2_select_version(peer.supported.data(), peer.supported.size(),
                                                          versions, count);
            return 0;
        };
        out.rand = [](uint8_t *dest, std::size_t length, const ngtcp2_rand_ctx *) {
            if (gnutls_rnd(GNUTLS_RND_RANDOM, dest, length) < 0) std::abort();
        };
        out.get_new_connection_id2 =
            [](ngtcp2_conn *, ngtcp2_cid *cid, ngtcp2_stateless_reset_token *token,
               std::size_t length, void *) {
                cid->datalen = length;
                if (gnutls_rnd(GNUTLS_RND_RANDOM, cid->data, length) < 0 ||
                    gnutls_rnd(GNUTLS_RND_RANDOM, token->data, sizeof(token->data)) < 0) {
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
                return 0;
            };
        out.update_key = ngtcp2_crypto_update_key_cb;
        out.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
        out.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
        out.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
        out.version_negotiation =
            [](ngtcp2_conn *conn, uint32_t version, const ngtcp2_cid *dcid, void *user) {
                std::cout << "CANDIDATE " << version << ' ' << cid_hex(*dcid) << '\n';
                return ngtcp2_crypto_version_negotiation_cb(conn, version, dcid, user);
            };
        return out;
    }

    void open_connection(uint32_t version, const ngtcp2_pkt_hd *initial = nullptr,
                         const ngtcp2_cid *original_dcid = nullptr) {
        auto cb = callbacks();
        ngtcp2_settings settings{};
        ngtcp2_settings_default(&settings);
        settings.initial_ts = now();
        settings.handshake_timeout = timeout;
        settings.max_tx_udp_payload_size = packet_size;
        settings.no_pmtud = 1;
        settings.available_versions = available.data();
        settings.available_versionslen = available.size();
        settings.preferred_versions = supported.data();
        settings.preferred_versionslen = supported.size();
        if (!server) settings.original_version = first_version;
        if (qlog.is_open()) {
            settings.qlog_write = [](void *user, uint32_t, const void *data, std::size_t length) {
                auto &peer = *static_cast<Peer *>(user);
                peer.qlog.write(static_cast<const char *>(data), static_cast<std::streamsize>(length));
                peer.qlog.flush();
            };
        }

        ngtcp2_transport_params params{};
        ngtcp2_transport_params_default(&params);
        params.initial_max_data = 512 * 1024;
        params.initial_max_streams_bidi = 1;
        params.initial_max_stream_data_bidi_local = 256 * 1024;
        params.initial_max_stream_data_bidi_remote = 256 * 1024;
        params.max_idle_timeout = timeout;
        auto local_cid = new_cid();
        auto remote_cid = initial ? initial->scid : new_cid();
        auto quic_path = path();
        if (server) {
            params.original_dcid_present = 1;
            params.original_dcid = original_dcid ? *original_dcid : initial->dcid;
            if (original_dcid) {
                params.retry_scid_present = 1;
                params.retry_scid = initial->dcid;
                settings.token = initial->token;
                settings.tokenlen = initial->tokenlen;
                settings.token_type = NGTCP2_TOKEN_TYPE_RETRY;
            }
            check_quic(ngtcp2_conn_server_new(&conn, &remote_cid, &local_cid, &quic_path, version,
                                               &cb, &settings, &params, nullptr, this), "server connection");
        } else {
            check_quic(ngtcp2_conn_client_new(&conn, &remote_cid, &local_cid, &quic_path, version,
                                               &cb, &settings, &params, nullptr, this), "client connection");
        }
        auto wire_dcid = server ? initial->dcid : remote_cid;
        auto wire_scid = server ? initial->scid : local_cid;
        std::cout << "ATTEMPT " << ++attempts << ' ' << version
                  << ' ' << cid_hex(wire_dcid) << ' ' << cid_hex(wire_scid) << '\n';
        configure_tls(version);
    }

    void send_packet(const uint8_t *data, ngtcp2_ssize length) {
        if (length < 0) check_quic(static_cast<int>(length), "write packet");
        if (length == 0) return;
        auto written = sendto(socket, data, static_cast<std::size_t>(length), 0,
                              reinterpret_cast<const sockaddr *>(&remote), sizeof(remote));
        check_sys(written == length, "sendto");
    }

    bool accept_initial(const uint8_t *bytes, std::size_t length) {
        ngtcp2_pkt_hd header{};
        if (ngtcp2_accept(&header, bytes, length) != 0) return false;
        if (std::find(supported.begin(), supported.end(), header.version) == supported.end()) {
            std::array<uint8_t, packet_size> out{};
            auto size = ngtcp2_pkt_write_version_negotiation(
                out.data(), out.size(), 0, header.scid.data, header.scid.datalen, header.dcid.data,
                header.dcid.datalen, supported.data(), supported.size());
            send_packet(out.data(), size);
            std::cout << "VN TX " << header.version << '\n';
            return false;
        }

        ngtcp2_cid original{};
        const ngtcp2_cid *orig_cid = nullptr;
        if (retry) {
            auto address = reinterpret_cast<const sockaddr *>(&remote);
            if (header.tokenlen == 0) {
                auto retry_cid = new_cid();
                std::array<uint8_t, NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2> token{};
                auto token_size = ngtcp2_crypto_generate_retry_token2(
                    token.data(), retry_secret.data(), retry_secret.size(), header.version,
                    address, sizeof(remote), &retry_cid, &header.dcid, now());
                if (token_size < 0) throw std::runtime_error("generate Retry token");
                std::array<uint8_t, packet_size> out{};
                auto size = ngtcp2_crypto_write_retry(
                    out.data(), out.size(), header.version, &header.scid, &retry_cid, &header.dcid,
                    token.data(), static_cast<std::size_t>(token_size));
                send_packet(out.data(), size);
                std::cout << "RETRY TX " << header.version << ' ' << cid_hex(retry_cid) << '\n';
                return false;
            }
            if (ngtcp2_crypto_verify_retry_token2(&original, header.token, header.tokenlen,
                                                 retry_secret.data(), retry_secret.size(),
                                                 header.version, address, sizeof(remote),
                                                 &header.dcid, timeout, now()) != 0) return false;
            orig_cid = &original;
        }
        open_connection(header.version, &header, orig_cid);
        return true;
    }

    void receive_packet() {
        std::array<uint8_t, 65536> bytes{};
        sockaddr_in source{};
        socklen_t address_length = sizeof(source);
        auto size = recvfrom(socket, bytes.data(), bytes.size(), 0,
                             reinterpret_cast<sockaddr *>(&source), &address_length);
        check_sys(size >= 0, "recvfrom");
        if (!conn && server) remote = source;
        if (source.sin_port != remote.sin_port ||
            source.sin_addr.s_addr != remote.sin_addr.s_addr) return;
        if (!conn && !accept_initial(bytes.data(), static_cast<std::size_t>(size))) return;
        auto quic_path = path();
        ngtcp2_pkt_info packet_info{};
        auto result = ngtcp2_conn_read_pkt(conn, &quic_path, &packet_info, bytes.data(),
                                          static_cast<std::size_t>(size), now());
        if (result == NGTCP2_ERR_DRAINING) closed = true;
        else if (result == NGTCP2_ERR_RECV_VERSION_NEGOTIATION && !server &&
                 attempts == 1 && fallback_version != 0 && session_mode == SessionMode::none) {
            std::cout << "VN RX " << fallback_version << '\n';
            reset_connection();
            open_connection(fallback_version);
        } else if (result == NGTCP2_ERR_CRYPTO) {
            throw std::runtime_error("read QUIC: TLS alert " +
                                     std::to_string(ngtcp2_conn_get_tls_alert2(conn)));
        } else {
            check_quic(result, "read packet");
        }
    }

    void send_pending() {
        if (!server && stream == -1 && (handshake_finished || early_requested)) {
            auto result = ngtcp2_conn_open_bidi_stream(conn, &stream, nullptr);
            if (result != NGTCP2_ERR_STREAM_ID_BLOCKED) check_quic(result, "open stream");
        }
        auto sent_at = now();
        for (;;) {
            std::array<uint8_t, packet_size> buffer{};
            ngtcp2_path_storage packet_path{};
            ngtcp2_path_storage_zero(&packet_path);
            ngtcp2_pkt_info info{};
            ngtcp2_ssize data_length = -1;
            bool can_write = stream != -1 && !send_finished && sent < send_limit;
            auto data = ngtcp2_vec{outgoing.data() + sent, send_limit - sent};
            auto flags = can_write && send_limit == outgoing.size() ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
            auto length = ngtcp2_conn_writev_stream(
                conn, &packet_path.path, &info, buffer.data(), buffer.size(), &data_length,
                flags, can_write ? stream : -1, can_write ? &data : nullptr, can_write ? 1 : 0, sent_at);
            if (length == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                length = ngtcp2_conn_write_pkt(conn, &packet_path.path, &info, buffer.data(),
                                               buffer.size(), sent_at);
            }
            if (length <= 0) {
                if (length < 0) check_quic(static_cast<int>(length), "write stream");
                break;
            }
            if (data_length >= 0) {
                sent += static_cast<std::size_t>(data_length);
                send_finished = sent == outgoing.size();
            }
            send_packet(buffer.data(), length);
        }
        ngtcp2_conn_update_pkt_tx_time(conn, sent_at);
        if (server && send_finished && received == outgoing.size() + 1) {
            ngtcp2_ccerr error{};
            ngtcp2_ccerr_default(&error);
            ngtcp2_ccerr_set_application_error(&error, 0, nullptr, 0);
            std::array<uint8_t, packet_size> buffer{};
            auto length = ngtcp2_conn_write_connection_close(conn, nullptr, nullptr, buffer.data(),
                                                            buffer.size(), &error, now());
            send_packet(buffer.data(), length);
            closed = true;
        } else if (!server && send_finished &&
                   (session_mode != SessionMode::seed || ticket_saved) && !pass) {
            std::cout << "PASS " << payload_size << ' ' << payload_size << '\n';
            pass = true;
        }
    }

    void run() {
        if (server) std::cout << "READY " << ntohs(local.sin_port) << '\n';
        else open_connection(first_version);
        auto deadline = now() + timeout;
        while (!closed) {
            if (conn) send_pending();
            if (closed) break;
            auto current = now();
            if (current >= deadline) throw std::runtime_error("UDP exchange timed out");
            auto expiry = conn ? ngtcp2_conn_get_expiry2(conn) : deadline;
            if (conn && expiry <= current) {
                check_quic(ngtcp2_conn_handle_expiry(conn, current), "handle expiry");
                continue;
            }
            auto wait = std::min(expiry, deadline) - current;
            auto wait_ms = static_cast<int>((wait + NGTCP2_MILLISECONDS - 1) / NGTCP2_MILLISECONDS);
            pollfd polling{socket, POLLIN, 0};
            auto ready = poll(&polling, 1, wait_ms);
            if (ready < 0 && errno == EINTR) continue;
            check_sys(ready >= 0, "poll");
            if (ready > 0) receive_packet();
        }
        auto expected_received = payload_size + static_cast<std::size_t>(key_update)
                                 + static_cast<std::size_t>(server);
        if (!send_finished || received != expected_received ||
            (!server && session_mode == SessionMode::seed && !ticket_saved)) {
            throw std::runtime_error("connection closed before exchange completed");
        }
        if (!pass) std::cout << "PASS " << payload_size << ' ' << payload_size << '\n';
    }
};

} // namespace

int main(int argc, char **argv) {
    std::cout << std::unitbuf;
    if (argc == 2 && std::string_view(argv[1]) == "--version") {
        std::cout << ngtcp2_version(0)->version_str << " GnuTLS " << gnutls_check_version(nullptr) << '\n';
        return 0;
    }
    try {
        if (argc != 8 && argc != 9) {
            throw std::runtime_error(
                "usage: ngtcp2-peer <client|server> <supported> <initial> <retry> "
                "<relay-port> <cert-dir> <key-update> [available]");
        }
        auto role = std::string_view(argv[1]);
        if (role != "server" && role != "client") throw std::runtime_error("unexpected role");
        auto supported = parse_versions(argv[2]);
        auto available = argc == 9 ? parse_versions(argv[8]) : supported;
        auto initial = parse_version(argv[3]);
        if (role == "client" &&
            (std::find(supported.begin(), supported.end(), initial) == supported.end() ||
             std::find(available.begin(), available.end(), initial) == available.end())) {
            throw std::runtime_error("initial version missing from client configuration");
        }
        std::size_t port_end = 0;
        auto port = std::stoul(argv[5], &port_end);
        if (port_end != std::strlen(argv[5]) || port > UINT16_MAX ||
            (role == "client" && port == 0)) {
            throw std::runtime_error("invalid relay port");
        }
        umask(0077);
        check_tls(gnutls_global_init(), "GnuTLS init");
        Peer peer(role == "server", parse_flag(argv[4]), parse_flag(argv[7]), initial,
                  std::move(supported), std::move(available), argv[6]);
        peer.prepare(static_cast<uint16_t>(port));
        peer.run();
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "ngtcp2-peer: " << error.what() << '\n';
        return 1;
    }
}
