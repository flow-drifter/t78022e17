#![no_main]
use libfuzzer_sys::fuzz_target;
use picket_download::http::archive::Format;
fuzz_target!(|input: &[u8]| {
    picket_download_fuzz::exercise(input, Format::Gzip);
});
