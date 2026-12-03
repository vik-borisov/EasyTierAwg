use boringtun::device::{DeviceConfig, DeviceHandle};
use boringtun::noise::amnezia::{AmneziaConfig, AmneziaImitationProtocol};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--version"] {
        println!("WireSock device launcher (BoringTun 0.8.0)");
        return Ok(());
    }
    let [interface, mode] = args.as_slice() else {
        return Err("usage: wiresock-device INTERFACE plain|quic".into());
    };
    let protocol = match mode.as_str() {
        "plain" => AmneziaImitationProtocol::None,
        "quic" => AmneziaImitationProtocol::Quic,
        _ => return Err(format!("unsupported mode {mode}").into()),
    };
    let config = DeviceConfig {
        n_threads: 2,
        use_multi_queue: false,
        probe_reply_bytes_per_sec: None,
        amnezia: AmneziaConfig::default().with_protocol_imitation(protocol, None),
        ..Default::default()
    };
    DeviceHandle::new(interface, config)?.wait();
    Ok(())
}
