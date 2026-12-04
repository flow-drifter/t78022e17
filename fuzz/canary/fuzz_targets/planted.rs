//! A crash only coverage guidance finds quickly: each matching byte opens one more branch, so a
//! guided fuzzer walks to `PICKET!!` in seconds, while blind mutation would need about 2^64 tries.
#![no_main]

use libfuzzer_sys::fuzz_target;

const PLANTED: &[u8; 8] = b"PICKET!!";

fuzz_target!(|data: &[u8]| {
    let mut matched = 0;
    for (byte, want) in data.iter().zip(PLANTED) {
        if byte != want {
            break;
        }
        matched += 1;
        // One branch per prefix length, so each step is new coverage.
        match matched {
            1 => std::hint::black_box(1),
            2 => std::hint::black_box(2),
            3 => std::hint::black_box(3),
            4 => std::hint::black_box(4),
            5 => std::hint::black_box(5),
            6 => std::hint::black_box(6),
            7 => std::hint::black_box(7),
            _ => panic!("planted crash found"),
        };
    }
});
