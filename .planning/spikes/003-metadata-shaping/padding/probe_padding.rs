use bytes::BytesMut;

mod production {
    use bytes::BytesMut;
    include!("pinned_padding.rs");
}

fn exercise(prefix_length: usize, payload_length: usize) -> usize {
    let original = vec![0x42; prefix_length + payload_length];
    let mut record = BytesMut::from(original.as_slice());
    production::pad_record(&mut record);

    let wire_length = record.len();
    assert_eq!(wire_length, production::encoded_size(original.len()));
    assert_eq!(wire_length % 64, 0);
    assert!((1..=64).contains(&(wire_length - original.len())));
    assert_eq!(&record[..original.len()], &original);
    assert_eq!(
        production::unpadded_size(&record[prefix_length..], prefix_length),
        Some(payload_length)
    );
    assert_eq!(
        production::unpadded_size(&record[prefix_length..wire_length - 1], prefix_length),
        None
    );
    record[wire_length - 1] = 0;
    assert_eq!(
        production::unpadded_size(&record[prefix_length..], prefix_length),
        None
    );
    wire_length
}

fn main() {
    const EXAMPLES: [usize; 16] = [
        16, 32, 48, 59, 60, 63, 64, 65, 123, 124, 127, 128, 255, 256, 1500, 65535,
    ];
    println!("prefix_bytes,payload_bytes,unpadded_bytes,padded_bytes,extra_bytes");
    for prefix_length in [0, 4] {
        for payload_length in 16..=2048 {
            exercise(prefix_length, payload_length);
        }
        for payload_length in EXAMPLES {
            let wire_length = exercise(prefix_length, payload_length);
            let unpadded_length = prefix_length + payload_length;
            println!(
                "{prefix_length},{payload_length},{unpadded_length},{wire_length},{}",
                wire_length - unpadded_length
            );
        }
    }
}
