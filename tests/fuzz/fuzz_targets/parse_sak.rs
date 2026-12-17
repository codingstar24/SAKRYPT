#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use sakrypt_core::container::parse_container_reader;

fuzz_target!(|data: &[u8]| {
    let mut cursor = Cursor::new(data);
    let _ = parse_container_reader(&mut cursor, data.len() as u64);
});
