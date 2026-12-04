// Standalone calibrator; build.py prepends the exact private clock module path.
use std::time::{Duration, Instant};

fn main() {
    let (mono_ns,cpu_ns,mono_errno,cpu_errno) = clock::resolution();
    let pid = clock::snapshot().pid;
    print!("{{\"schema\":1,\"pid\":{pid},\"clock_resolution\":{{\"mono_ns\":{mono_ns},\"cpu_ns\":{cpu_ns},\"mono_errno\":{mono_errno},\"cpu_errno\":{cpu_errno}}},\"counts\":{{\"fast\":128,\"compute\":8,\"sleep\":8}},\"intervals\":[");
    let mut first = true;
    let mut accumulator = 0x1234_5678_9abc_def0_u64;
    for (kind,count,requested_ns) in [("fast",128,0),("compute",8,100_000_000),("sleep",8,100_000_000)] {
        for index in 0..count {
            let start = clock::snapshot();
            if kind == "compute" {
                let begin = Instant::now();
                while begin.elapsed() < Duration::from_nanos(requested_ns) {
                    for _ in 0..256 {
                        accumulator = std::hint::black_box(accumulator.rotate_left(13).wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(17));
                    }
                }
            } else if kind == "sleep" {
                std::thread::sleep(Duration::from_nanos(requested_ns));
            }
            let end = clock::snapshot();
            if !first { print!(","); }
            first = false;
            print!("{{\"kind\":\"{kind}\",\"index\":{index},\"requested_ns\":{requested_ns},\"start\":{},\"end\":{}}}",clock::json(&start),clock::json(&end));
        }
    }
    std::hint::black_box(accumulator);
    println!("]}}");
}
