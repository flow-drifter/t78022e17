use picket_provider_sdk::download::archive::{self, Format, Limits};

pub fn exercise(bytes: &[u8], format: Format) {
    let limits = Limits {
        compressed_bytes: 16384,
        expanded_bytes: 16384,
        member_bytes: 4096,
        members: 8,
        path_bytes: 100,
        seconds: 1,
    };
    let _ = archive::read(
        bytes,
        format,
        &limits,
        || Ok(()),
        |_, reader| {
            std::io::copy(reader, &mut std::io::sink())?;
            Ok(())
        },
    );
}
