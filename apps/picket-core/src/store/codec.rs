//! Varints, a bounds-checked reader, and the framing of every stored part.
//!
//! A part (a block of records, a run table, an index, a footer) is stored as a codec tag, its
//! bytes and a CRC-32 of both. Tag 0 keeps the bytes as they are; tag 1 keeps their length and
//! a raw DEFLATE stream. Every read checks the CRC before it looks at anything else, and a
//! compressed part inflates to exactly the length it declares or the read fails.

use std::cell::RefCell;
use std::io::Write;

use super::fs::{self, FileRead};
use super::{Result, StoreError, corrupt};

thread_local! {
    /// Reusable raw DEFLATE inflater per worker thread, avoiding repeated 32 KiB+ state allocation.
    static INFLATER: RefCell<flate2::Decompress> = RefCell::new(flate2::Decompress::new(false));
}

/// DEFLATE level of stored parts (decision 0003: level 3 measured as the best trade).
const DEFLATE_LEVEL: u32 = 3;
/// The largest part a reader inflates: a part that declares more is damaged, not large.
pub const MAX_PART: usize = 64 << 20;
const TAG_STORED: u8 = 0;
const TAG_DEFLATE: u8 = 1;

/// Appends `v` as LEB128.
pub fn put_var(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v.to_le_bytes()[0] | 0x80);
        v >>= 7;
    }
    out.push(v.to_le_bytes()[0]);
}

/// Appends a length and the bytes.
pub fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_var(out, b.len() as u64);
    out.extend_from_slice(b);
}

/// Zigzag: small magnitudes of either sign become small varints.
pub fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)).cast_unsigned()
}

/// The inverse of [`zigzag`].
pub fn unzigzag(v: u64) -> i64 {
    (v >> 1).cast_signed() ^ -((v & 1).cast_signed())
}

/// A forward reader over bytes that came from a file: every access is bounds-checked and a
/// short or malformed input is [`StoreError::Corrupt`], never a panic.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf, pos: 0 }
    }

    /// Bytes read so far.
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// True when nothing is left.
    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// The bytes left.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn u8(&mut self) -> Result<u8> {
        match self.buf.get(self.pos) {
            Some(b) => {
                self.pos += 1;
                Ok(*b)
            }
            None => corrupt("truncated part"),
        }
    }

    /// One LEB128 integer (at most ten bytes).
    pub fn var(&mut self) -> Result<u64> {
        let mut v = 0u64;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            if shift == 63 && b > 1 {
                return corrupt("varint overflows");
            }
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
            shift += 7;
            if shift > 63 {
                return corrupt("varint too long");
            }
        }
    }

    /// A varint that must fit a `usize` (a length or a count).
    pub fn var_usize(&mut self) -> Result<usize> {
        usize::try_from(self.var()?).or_else(|_| corrupt("length out of range"))
    }

    /// A varint that must fit a `u32`.
    pub fn var_u32(&mut self) -> Result<u32> {
        u32::try_from(self.var()?).or_else(|_| corrupt("value out of range"))
    }

    /// The next `n` bytes.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.buf.len());
        match end {
            Some(end) => {
                let b = &self.buf[self.pos..end];
                self.pos = end;
                Ok(b)
            }
            None => corrupt("truncated part"),
        }
    }

    /// A length and that many bytes ([`put_bytes`]).
    pub fn len_bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.var_usize()?;
        self.bytes(n)
    }

    /// The next `N` bytes as an array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let b = self.bytes(N)?;
        <[u8; N]>::try_from(b).or_else(|_| corrupt("truncated part"))
    }

    pub fn u32_le(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub fn u64_le(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    pub fn i64_le(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.array()?))
    }
}

/// CRC-32 (IEEE) of `b`.
pub fn crc32(b: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(b);
    c.sum()
}

/// True for the first byte of a framed part this build can read.
pub fn known_tag(tag: u8) -> bool {
    matches!(tag, TAG_STORED | TAG_DEFLATE)
}

/// Frames `raw` as a stored part into `out` (cleared first): compressed when `compress` and the
/// stream is smaller than the bytes, plain otherwise.
pub fn pack(raw: &[u8], compress: bool, out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    if raw.len() > MAX_PART {
        return super::misuse("a part larger than a reader accepts");
    }
    if compress && raw.len() > 32 {
        out.push(TAG_DEFLATE);
        put_var(out, raw.len() as u64);
        let head = out.len();
        let mut enc =
            flate2::write::DeflateEncoder::new(std::mem::take(out), flate2::Compression::new(DEFLATE_LEVEL));
        enc.write_all(raw)?;
        *out = enc.finish()?;
        if out.len() - head >= raw.len() {
            out.clear();
        }
    }
    if out.is_empty() {
        out.push(TAG_STORED);
        out.extend_from_slice(raw);
    }
    let crc = crc32(out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(())
}

/// Inflates a raw DEFLATE stream into `out` (already cleared), requiring exact length `expected`
/// and rejecting any trailing bytes past `StreamEnd`. Never writes more than `expected + 1` bytes
/// even when `out` carries large spare capacity from an earlier call, and clears `out` on error.
fn inflate_exact(
    dec: &mut flate2::Decompress,
    input: &[u8],
    expected: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    const CHUNK: usize = 16 * 1024;
    dec.reset(false);
    let limit = expected.saturating_add(1);
    out.reserve(expected.min(64 * 1024));
    let mut in_pos = 0usize;
    let mut scratch = [0u8; CHUNK];
    loop {
        let avail_out = limit.saturating_sub(out.len());
        if avail_out == 0 {
            out.clear();
            return corrupt("part inflates to another length than it declares");
        }
        let chunk_len = avail_out.min(scratch.len());
        let before_in = dec.total_in();
        let before_out = dec.total_out();
        let status = dec.decompress(
            &input[in_pos..],
            &mut scratch[..chunk_len],
            flate2::FlushDecompress::None,
        );
        let consumed = usize::try_from(dec.total_in().saturating_sub(before_in)).unwrap_or(0);
        let produced = usize::try_from(dec.total_out().saturating_sub(before_out)).unwrap_or(0);
        in_pos += consumed;
        if produced > 0 {
            out.extend_from_slice(&scratch[..produced]);
        }
        match status {
            Ok(flate2::Status::StreamEnd) => {
                if in_pos != input.len() {
                    out.clear();
                    return corrupt("part has trailing bytes after deflate stream");
                }
                if out.len() != expected {
                    out.clear();
                    return corrupt("part inflates to another length than it declares");
                }
                return Ok(());
            }
            Ok(flate2::Status::Ok | flate2::Status::BufError) => {
                if consumed == 0 && produced == 0 {
                    out.clear();
                    return corrupt("part does not inflate: truncated deflate stream");
                }
            }
            Err(e) => {
                out.clear();
                return Err(StoreError::Corrupt(format!("part does not inflate: {e}")));
            }
        }
    }
}

/// The bytes of a stored part into `out` (cleared first), after its CRC check.
pub fn unpack(framed: &[u8], out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    let Some(body_len) = framed.len().checked_sub(4).filter(|n| *n >= 1) else {
        return corrupt("part too short");
    };
    let (body, tail) = framed.split_at(body_len);
    let want = u32::from_le_bytes(<[u8; 4]>::try_from(tail).map_err(|_| short())?);
    if crc32(body) != want {
        return corrupt("part checksum mismatch");
    }
    let mut r = Reader::new(body);
    match r.u8()? {
        TAG_STORED => {
            out.extend_from_slice(&body[1..]);
            Ok(())
        }
        TAG_DEFLATE => {
            let n = r.var_usize()?;
            if n > MAX_PART {
                return corrupt("part declares an impossible length");
            }
            let stream = &body[r.pos()..];
            INFLATER.with(|cell| match cell.try_borrow_mut() {
                Ok(mut dec) => inflate_exact(&mut dec, stream, n, out),
                Err(_) => {
                    let mut dec = flate2::Decompress::new(false);
                    inflate_exact(&mut dec, stream, n, out)
                }
            })
        }
        _ => corrupt("unknown part codec"),
    }
}

fn short() -> StoreError {
    StoreError::Corrupt("part too short".into())
}

/// Reads the part of `len` bytes at `off` and unpacks it into `out`.
pub fn read_part(
    file: &dyn FileRead,
    off: u64,
    len: u64,
    raw: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Result<()> {
    let Ok(len) = usize::try_from(len) else {
        return corrupt("part length out of range");
    };
    if len > MAX_PART {
        return corrupt("part length out of range");
    }
    fs::read_exact_at(file, off, len, raw)?;
    unpack(raw, out)
}

/// The end of a file, before its hash: where its footer is and how long, and a CRC-32 of both.
pub fn trailer(footer_off: u64, footer_len: u32) -> Vec<u8> {
    let mut tail = Vec::with_capacity(16);
    tail.extend_from_slice(&footer_off.to_le_bytes());
    tail.extend_from_slice(&footer_len.to_le_bytes());
    let crc = crc32(&tail);
    tail.extend_from_slice(&crc.to_le_bytes());
    tail
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_round_trip_at_the_edges() {
        for v in [
            0u64,
            1,
            127,
            128,
            16_383,
            16_384,
            u64::from(u32::MAX),
            u64::MAX - 1,
            u64::MAX,
        ] {
            let mut b = Vec::new();
            put_var(&mut b, v);
            let mut r = Reader::new(&b);
            assert_eq!(r.var().unwrap(), v);
            assert!(r.is_empty());
        }
        for v in [0i64, 1, -1, 63, -64, i64::MAX, i64::MIN] {
            assert_eq!(unzigzag(zigzag(v)), v);
        }
        assert_eq!(zigzag(-1), 1);
        assert_eq!(zigzag(1), 2);
    }

    #[test]
    fn a_malformed_varint_is_an_error() {
        // Eleven continuation bytes, and a tenth byte that overflows 64 bits.
        assert!(Reader::new(&[0x80; 11]).var().is_err());
        let mut over = vec![0xff; 9];
        over.push(0x02);
        assert!(Reader::new(&over).var().is_err());
        assert!(Reader::new(&[0x80]).var().is_err());
        assert!(Reader::new(&[5, 1, 2]).len_bytes().is_err());
    }

    #[test]
    fn parts_round_trip_plain_and_compressed() {
        let texts: [&[u8]; 4] = [
            b"",
            b"x",
            &[7u8; 5000],
            b"com.example.ads com.example.ads2 com.example.ads3",
        ];
        for raw in texts {
            for compress in [false, true] {
                let mut framed = Vec::new();
                pack(raw, compress, &mut framed).unwrap();
                let mut back = vec![1, 2, 3];
                unpack(&framed, &mut back).unwrap();
                assert_eq!(back, raw);
            }
        }
        let mut framed = Vec::new();
        pack(&[7u8; 5000], true, &mut framed).unwrap();
        assert_eq!(framed[0], TAG_DEFLATE);
        assert!(framed.len() < 100);
        // Bytes that do not compress stay plain.
        let noise: Vec<u8> = (0..200u32)
            .flat_map(|i| blake3::hash(&i.to_le_bytes()).as_bytes()[..8].to_vec())
            .collect();
        pack(&noise, true, &mut framed).unwrap();
        assert_eq!(framed[0], TAG_STORED);
    }

    /// Core compresses with zlib-rs and the edge with miniz_oxide: each reads what the other wrote.
    #[test]
    fn parts_of_another_deflate_implementation_are_read_and_the_other_way_round() {
        let names: String = (0..40_000)
            .map(|i| format!("a{}.ads{i}.example\n", i % 97))
            .collect();
        for raw in [
            &b"com.example.ads com.example.ads2 com.example.ads3"[..],
            names.as_bytes(),
        ] {
            let mut framed = Vec::new();
            pack(raw, true, &mut framed).unwrap();
            assert_eq!(framed[0], TAG_DEFLATE);
            let mut part = Reader::new(&framed[1..framed.len() - 4]);
            assert_eq!(part.var_usize().unwrap(), raw.len());
            let stream = part.bytes(part.remaining()).unwrap();
            assert_eq!(miniz_oxide::inflate::decompress_to_vec(stream).unwrap(), raw);

            for level in [1, 3, 9] {
                let mut body = vec![TAG_DEFLATE];
                put_var(&mut body, raw.len() as u64);
                body.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(raw, level));
                body.extend_from_slice(&crc32(&body).to_le_bytes());
                let mut back = Vec::new();
                unpack(&body, &mut back).unwrap();
                assert_eq!(back, raw);
            }
        }
    }

    #[test]
    fn a_damaged_part_fails_its_check() {
        let mut framed = Vec::new();
        pack(&[9u8; 4000], true, &mut framed).unwrap();
        let mut out = Vec::new();
        for i in 0..framed.len() {
            let mut bad = framed.clone();
            bad[i] ^= 0x10;
            assert!(unpack(&bad, &mut out).is_err(), "flip at {i}");
        }
        for n in 0..framed.len() {
            assert!(unpack(&framed[..n], &mut out).is_err(), "cut at {n}");
        }
    }

    #[test]
    fn a_part_that_lies_about_its_length_fails() {
        // A valid CRC over a stream that inflates to more, and to less, than it declares.
        for declared in [10u64, 9000] {
            let mut body = vec![TAG_DEFLATE];
            put_var(&mut body, declared);
            let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(3));
            enc.write_all(&[1u8; 5000]).unwrap();
            body.extend_from_slice(&enc.finish().unwrap());
            let crc = crc32(&body);
            body.extend_from_slice(&crc.to_le_bytes());
            let mut out = Vec::new();
            assert!(unpack(&body, &mut out).is_err());
        }
    }

    #[test]
    fn inflater_recovers_after_error_and_rejects_trailing_and_oversized_capacity_overrun() {
        let valid_raw = b"com.example.alpha com.example.beta com.example.gamma ".repeat(80);
        let mut valid_framed = Vec::new();
        pack(&valid_raw, true, &mut valid_framed).unwrap();
        assert_eq!(valid_framed[0], TAG_DEFLATE);

        // 1. Corrupt/truncated DEFLATE payload must fail, clear `out`, and leave thread-local
        //    `INFLATER` healthy for subsequent valid calls on the same thread.
        let mut truncated = valid_framed[..valid_framed.len() / 2].to_vec();
        let crc = crc32(&truncated);
        truncated.extend_from_slice(&crc.to_le_bytes());
        let mut out = vec![0xAA; 64];
        assert!(unpack(&truncated, &mut out).is_err());
        assert!(out.is_empty(), "out must be cleared on inflate error");

        unpack(&valid_framed, &mut out).unwrap();
        assert_eq!(out, valid_raw, "INFLATER must recover after corrupt input");

        // 2. Trailing byte after StreamEnd with valid framing CRC must be rejected.
        let mut trailing_body = valid_framed[..valid_framed.len() - 4].to_vec();
        trailing_body.push(0x00);
        let trailing_crc = crc32(&trailing_body);
        trailing_body.extend_from_slice(&trailing_crc.to_le_bytes());
        let mut out = vec![0xBB; 32];
        assert!(unpack(&trailing_body, &mut out).is_err());
        assert!(out.is_empty(), "out must be cleared on trailing bytes error");

        // 3. Oversized spare capacity on a reused Vec must NOT allow inflation past `declared + 1`.
        let mut lying = vec![TAG_DEFLATE];
        put_var(&mut lying, 10);
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(3));
        enc.write_all(&[0x42u8; 8000]).unwrap();
        lying.extend_from_slice(&enc.finish().unwrap());
        let lying_crc = crc32(&lying);
        lying.extend_from_slice(&lying_crc.to_le_bytes());

        let mut reused = Vec::with_capacity(64 * 1024);
        reused.extend_from_slice(b"stale");
        assert!(unpack(&lying, &mut reused).is_err());
        assert!(reused.is_empty(), "out must be cleared on overrun error");

        // Still healthy immediately afterward on the same thread.
        unpack(&valid_framed, &mut reused).unwrap();
        assert_eq!(reused, valid_raw);
    }
}
