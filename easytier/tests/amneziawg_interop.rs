#![cfg(feature = "amneziawg")]

use std::{
    fs,
    io::{BufRead, BufReader, ErrorKind, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use boringtun_amneziawg::{
    noise::{
        Tunn, TunnResult,
        amnezia::{AmneziaConfig, AwgTimers},
        errors::WireGuardError,
        handshake::ObfuscationRanges,
        rate_limiter::RateLimiter,
    },
    x25519::{PublicKey, StaticSecret},
};

const GO_REV: &str = "08fe3d33bbb116be09a6183d02609311b8b0c9e8";
const RUST_KEY: [u8; 32] = [0x23; 32];
const GO_KEY: [u8; 32] = [0x45; 32];
const HEADER_KEY: [u8; 32] = [0x8b; 32];
const S: [u16; 4] = [20, 24, 28, 32];
const H: [u32; 4] = [169_887_817, 390_382_747, 1_033_691_040, 1_526_332_224];
const J: (u16, u16, u16) = (3, 62, 89);
const RUST_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const GO_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const RUST_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
const GO_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(9);

#[derive(Clone, Copy, Default)]
struct Profile {
    awg: bool,
    random_trailers: bool,
    disable_cookies: bool,
    header_protection: bool,
    content_padding: bool,
    fast_rekey: bool,
    different_h1: bool,
}

impl Profile {
    fn headers(self) -> [u32; 4] {
        let mut headers = H;
        if self.different_h1 {
            headers[0] += 100;
        }
        headers
    }

    fn rust(self, peer_key: PublicKey, force_cookie: bool) -> Tunn {
        let obfuscation = if self.awg {
            let [h1, h2, h3, h4] = self.headers();
            ObfuscationRanges::new(h1, h1 + 5, h2, h2 + 5, h3, h3 + 5, h4, h4 + 5).unwrap()
        } else {
            ObfuscationRanges::default()
        };
        let mut config = if self.awg {
            AmneziaConfig::new(S[0], S[1], S[2], S[3]).with_pre_handshake_junk(J.0, J.1, J.2, 0)
        } else {
            AmneziaConfig::default()
        };
        config = config
            .with_random_trailers(self.random_trailers)
            .with_disable_cookies(self.disable_cookies);
        if self.header_protection {
            config = config.with_header_protection(HEADER_KEY);
        }
        if self.content_padding {
            config = config.with_content_padding_addition(8, 120, 1420);
        }
        if self.fast_rekey {
            config = config.with_tunable_timers(AwgTimers {
                rekey_after_time: (2, 2),
                rekey_timeout: (1, 1),
                ..Default::default()
            });
        }
        config.validate().unwrap();
        let private = StaticSecret::from(RUST_KEY);
        let limiter =
            force_cookie.then(|| Arc::new(RateLimiter::new(&PublicKey::from(&private), 0)));
        Tunn::new_with_obfuscation(
            private,
            peer_key,
            None,
            None,
            1,
            limiter,
            obfuscation,
            config,
        )
        .unwrap()
    }

    fn go_config(self, endpoint: SocketAddr) -> String {
        // These keys and IP addresses are dedicated test fixtures.
        let mut lines = format!("private_key={}\nlisten_port=0\n", hex(&GO_KEY));
        if self.awg {
            let (jc, jmin, jmax) = J;
            lines.push_str(&format!("jc={jc}\njmin={jmin}\njmax={jmax}\n"));
            for (i, (size, header)) in S.into_iter().zip(self.headers()).enumerate() {
                let n = i + 1;
                let end = header + 5;
                lines.push_str(&format!("s{n}={size}\nh{n}={header}-{end}\n"));
            }
        }
        if self.random_trailers {
            lines.push_str("random_trailers=true\n");
        }
        if self.disable_cookies {
            lines.push_str("disable_cookies=true\n");
        }
        if self.header_protection {
            lines.push_str(&format!("header_protection_key={}\n", hex(&HEADER_KEY)));
        }
        if self.content_padding {
            lines.push_str("content_padding_addition=8-120\n");
        }
        if self.fast_rekey {
            lines.push_str("rekey_after_time=2\nrekey_timeout=1\n");
        }
        let rust_public = PublicKey::from(&StaticSecret::from(RUST_KEY));
        lines.push_str(&format!(
            "public_key={}\nendpoint={endpoint}\nallowed_ip={RUST_V4}/32\nallowed_ip={RUST_V6}/128\n",
            hex(rust_public.as_bytes())
        ));
        lines
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Peer {
    Rust,
    Go,
}

struct GoProcess {
    child: Child,
    input: ChildStdin,
    output: mpsc::Receiver<String>,
    port: u16,
}

impl GoProcess {
    fn start(binary: &Path, config_path: &Path, config: String) -> Self {
        fs::write(config_path, config).unwrap();
        let mut child = Command::new(binary)
            .arg(config_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start amneziawg-go peer");
        let input = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, output) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        let mut process = Self {
            child,
            input,
            output,
            port: 0,
        };
        let ready = process
            .output
            .recv_timeout(TRANSFER_TIMEOUT)
            .expect("amneziawg-go readiness");
        process.port = ready
            .strip_prefix("port ")
            .expect("amneziawg-go listening port")
            .parse()
            .unwrap();
        process
    }

    fn command(&mut self, data: &str) {
        writeln!(self.input, "{data}").expect("write Go peer command");
        self.input.flush().unwrap();
    }

    fn try_message(&self) -> Option<String> {
        match self.output.try_recv() {
            Ok(line) => Some(line),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => panic!("amneziawg-go exited during scenario"),
        }
    }
}

impl Drop for GoProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Interop {
    go: GoProcess,
    rust: Tunn,
    socket: UdpSocket,
    wire_in: usize,
    wire_out: usize,
    cookie_challenges: usize,
}

impl Interop {
    fn start(
        binary: &Path,
        config_path: &Path,
        go: Profile,
        rust: Profile,
        wrong_key: bool,
        force_cookie: bool,
        outer_ip: IpAddr,
    ) -> Self {
        let socket = UdpSocket::bind(SocketAddr::new(outer_ip, 0)).expect("Rust UDP bind");
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let go = GoProcess::start(
            binary,
            config_path,
            go.go_config(socket.local_addr().unwrap()),
        );
        socket.connect(SocketAddr::new(outer_ip, go.port)).unwrap();
        let go_key = if wrong_key { [0x6b; 32] } else { GO_KEY };
        let rust = rust.rust(PublicKey::from(&StaticSecret::from(go_key)), force_cookie);
        Self {
            go,
            rust,
            socket,
            wire_in: 0,
            wire_out: 0,
            cookie_challenges: 0,
        }
    }

    fn send(&mut self, from: Peer, packet: &[u8]) {
        match from {
            Peer::Rust => {
                let mut out = [0; 2048];
                let result = self.rust.encapsulate(packet, &mut out);
                assert!(self.emit(result).is_none());
            }
            Peer::Go => self.go.command(&format!("send {}", BASE64.encode(packet))),
        }
    }

    fn emit(&mut self, result: TunnResult<'_>) -> Option<Vec<u8>> {
        match result {
            TunnResult::Done => None,
            TunnResult::WriteToNetwork(bytes) => {
                assert_eq!(self.socket.send(bytes).expect("send AWG UDP"), bytes.len());
                self.wire_out += 1;
                None
            }
            TunnResult::WriteToTunnelV4(bytes, _) | TunnResult::WriteToTunnelV6(bytes, _) => {
                Some(bytes.to_vec())
            }
            TunnResult::Err(err) => panic!("unexpected WireSock output error: {err:?}"),
        }
    }

    fn pump(&mut self) -> Option<Vec<u8>> {
        let mut out = [0; 2048];
        let tick = self.rust.update_timers(&mut out);
        assert!(self.emit(tick).is_none());

        let mut input = [0; 2048];
        let n = match self.socket.recv(&mut input) {
            Ok(0) => return None,
            Ok(n) => n,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return None;
            }
            Err(err) => panic!("receive AWG UDP: {err}"),
        };
        self.wire_in += 1;
        let endpoint = Some(self.socket.peer_addr().unwrap());
        let (result, kind) =
            self.rust
                .decapsulate_from_with_metadata(endpoint, &input[..n], &mut out);
        // In this profile an unauthenticated ingress that produces a control
        // response is a cookie challenge. Junk and mismatched tags produce none.
        if kind.is_none() && matches!(result, TunnResult::WriteToNetwork(_)) {
            self.cookie_challenges += 1;
        }
        match result {
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall) => {
                panic!("interop receive buffer too small")
            }
            TunnResult::Err(_) => None,
            TunnResult::WriteToNetwork(_) => {
                assert!(self.emit(result).is_none());
                loop {
                    let result = self.rust.decapsulate_from(None, &[], &mut out);
                    if matches!(result, TunnResult::Done) {
                        break;
                    }
                    assert!(self.emit(result).is_none());
                }
                None
            }
            _ => self.emit(result),
        }
    }

    fn transfer(&mut self, from: Peer, packet: &[u8], expect_delivery: bool) {
        self.send(from, packet);
        let timeout = if expect_delivery {
            TRANSFER_TIMEOUT
        } else {
            Duration::from_millis(450)
        };
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let at_rust = self.pump();
            let at_go = self.go.try_message().map(|line| {
                BASE64
                    .decode(line.strip_prefix("packet ").expect("Go peer packet"))
                    .unwrap()
            });
            let (actual, unexpected) = match from {
                Peer::Rust => (at_go, at_rust),
                Peer::Go => (at_rust, at_go),
            };
            assert!(unexpected.is_none(), "packet delivered to its sender");
            if let Some(actual) = actual {
                assert!(
                    expect_delivery,
                    "incompatible peers delivered a packet from {from:?}"
                );
                assert_eq!(actual, packet, "packet from {from:?} changed in transit");
                return;
            }
        }
        assert!(
            !expect_delivery,
            "packet from {from:?} did not arrive ({} UDP datagrams to Go, {} to Rust)",
            self.wire_out, self.wire_in
        );
        let datagrams = match from {
            Peer::Rust => self.wire_out,
            Peer::Go => self.wire_in,
        };
        assert_ne!(datagrams, 0, "negative scenario emitted no UDP traffic");
    }

    fn handshake(&mut self) -> String {
        self.go.command("handshake");
        let deadline = Instant::now() + TRANSFER_TIMEOUT;
        while Instant::now() < deadline {
            assert!(self.pump().is_none());
            if let Some(line) = self.go.try_message() {
                return line.strip_prefix("handshake ").unwrap().to_owned();
            }
        }
        panic!("Go handshake status did not arrive");
    }
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = bytes
        .chunks(2)
        .map(|chunk| {
            u32::from(u16::from_be_bytes([
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
            ]))
        })
        .sum::<u32>();
    while sum > u32::from(u16::MAX) {
        sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
    }
    !(sum as u16)
}

fn ip_packet(v6: bool, from: Peer, marker: u8) -> Vec<u8> {
    let payload = b"EasyTier AWG interop";
    let mut udp = vec![0; 8];
    udp.extend_from_slice(payload);
    udp.push(marker);
    let udp_len = u16::try_from(udp.len()).unwrap();
    udp[0..2].copy_from_slice(&1234u16.to_be_bytes());
    udp[2..4].copy_from_slice(&4321u16.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());

    let (mut ip, mut pseudo_header) = if v6 {
        let (src, dst) = if from == Peer::Rust {
            (RUST_V6, GO_V6)
        } else {
            (GO_V6, RUST_V6)
        };
        let mut ip = vec![0; 40];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&udp_len.to_be_bytes());
        ip[6] = 17;
        ip[7] = 64;
        ip[8..24].copy_from_slice(&src.octets());
        ip[24..40].copy_from_slice(&dst.octets());
        let mut pseudo = ip[8..40].to_vec();
        pseudo.extend_from_slice(&u32::from(udp_len).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        (ip, pseudo)
    } else {
        let (src, dst) = if from == Peer::Rust {
            (RUST_V4, GO_V4)
        } else {
            (GO_V4, RUST_V4)
        };
        let mut ip = vec![0; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(20 + udp_len).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&src.octets());
        ip[16..20].copy_from_slice(&dst.octets());
        let header_checksum = checksum(&ip);
        ip[10..12].copy_from_slice(&header_checksum.to_be_bytes());
        let mut pseudo = ip[12..20].to_vec();
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&udp_len.to_be_bytes());
        (ip, pseudo)
    };
    pseudo_header.extend_from_slice(&udp);
    let udp_checksum = match checksum(&pseudo_header) {
        0 => u16::MAX,
        sum => sum,
    };
    udp[6..8].copy_from_slice(&udp_checksum.to_be_bytes());
    ip.extend(udp);
    ip
}

fn build_go_peer(output: &Path) {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let go_dir = std::env::var_os("AWG_GO_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            crate_dir
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("amneziawg-go")
        });
    let expected = std::env::var("AWG_GO_REV").unwrap_or_else(|_| GO_REV.to_owned());
    let revision = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&go_dir)
        .output()
        .expect("inspect amneziawg-go revision");
    assert!(
        revision.status.success(),
        "amneziawg-go checkout missing at {}",
        go_dir.display()
    );
    assert_eq!(String::from_utf8_lossy(&revision.stdout).trim(), expected);
    let status = Command::new("git")
        .args(["status", "--porcelain", "--untracked-files=no"])
        .current_dir(&go_dir)
        .output()
        .unwrap();
    assert!(
        status.status.success() && status.stdout.is_empty(),
        "amneziawg-go tracked files differ from the pinned revision"
    );
    let fixture = output.with_extension("go");
    fs::write(&fixture, include_str!("fixtures/amneziawg_interop/main.go")).unwrap();
    let built = Command::new("go")
        .args(["build", "-mod=readonly", "-o"])
        .arg(output)
        .arg(fixture)
        .current_dir(go_dir)
        .status()
        .expect("build amneziawg-go peer");
    assert!(built.success(), "amneziawg-go helper did not build");
}

#[test]
#[ignore = "requires Go and the separate pinned amneziawg-go checkout"]
fn wiresock_and_amneziawg_go_exchange_ipv4_and_ipv6() {
    let dir = tempfile::tempdir().unwrap();
    let binary = dir
        .path()
        .join(format!("go-peer{}", std::env::consts::EXE_SUFFIX));
    let config = dir.path().join("go-peer.conf");
    build_go_peer(&binary);

    let vanilla = Profile::default();
    let awg = Profile {
        awg: true,
        ..vanilla
    };
    let trailers = Profile {
        random_trailers: true,
        ..awg
    };
    let no_cookies = Profile {
        disable_cookies: true,
        ..awg
    };
    let both = Profile {
        disable_cookies: true,
        ..trailers
    };
    let protected = Profile {
        header_protection: true,
        ..awg
    };
    let padded = Profile {
        content_padding: true,
        ..awg
    };
    let combined = Profile {
        header_protection: true,
        content_padding: true,
        fast_rekey: true,
        ..trailers
    };
    let different_tags = Profile {
        different_h1: true,
        ..trailers
    };
    let cases = [
        ("vanilla control", vanilla, vanilla, false, true),
        ("AWG H/S/J", awg, awg, false, true),
        ("RandomTrailers", trailers, trailers, false, true),
        ("DisableCookies", no_cookies, no_cookies, false, true),
        ("both AWG 3.1 flags", both, both, false, true),
        ("DisableCookies only in Rust", both, trailers, false, true),
        ("DisableCookies only in Go", trailers, both, false, true),
        ("header protection", protected, protected, false, true),
        ("content padding addition", padded, padded, false, true),
        (
            "header protection, CPA, rekey",
            combined,
            combined,
            false,
            true,
        ),
        ("mismatched H1", trailers, different_tags, false, false),
        ("wrong peer key", trailers, trailers, true, false),
    ];
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for (label, rust, go, wrong_key, deliver) in cases {
        for initiator in [Peer::Rust, Peer::Go] {
            eprintln!("{label}, {initiator:?} initiates");
            let mut tunnel = Interop::start(&binary, &config, go, rust, wrong_key, false, v4);
            tunnel.transfer(initiator, &ip_packet(false, initiator, 0), deliver);
            if !deliver {
                continue;
            }
            let responder = if initiator == Peer::Rust {
                Peer::Go
            } else {
                Peer::Rust
            };
            for (i, (v6, peer)) in [(false, responder), (true, initiator), (true, responder)]
                .into_iter()
                .enumerate()
            {
                tunnel.transfer(peer, &ip_packet(v6, peer, (i + 1) as u8), true);
            }
            if rust.fast_rekey {
                let baseline = tunnel.handshake();
                assert_ne!(baseline, "0.0");
                let deadline = Instant::now() + Duration::from_secs(4);
                let mut marker = 4u8;
                loop {
                    tunnel.transfer(initiator, &ip_packet(false, initiator, marker), true);
                    if tunnel.handshake() != baseline {
                        break;
                    }
                    assert!(Instant::now() < deadline, "rekey did not complete");
                    marker = marker.wrapping_add(1);
                }
                tunnel.transfer(
                    responder,
                    &ip_packet(true, responder, marker.wrapping_add(1)),
                    true,
                );
            }
        }
    }

    for disable_cookies in [false, true] {
        eprintln!(
            "Go initiates over IPv6 UDP, Rust forced under load, DisableCookies={disable_cookies}"
        );
        let rust = Profile {
            disable_cookies,
            ..trailers
        };
        let mut tunnel = Interop::start(
            &binary,
            &config,
            trailers,
            rust,
            false,
            true,
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        );
        tunnel.transfer(Peer::Go, &ip_packet(false, Peer::Go, 0), true);
        assert_eq!(tunnel.cookie_challenges > 0, !disable_cookies);
        tunnel.transfer(Peer::Rust, &ip_packet(true, Peer::Rust, 1), true);
    }
}
