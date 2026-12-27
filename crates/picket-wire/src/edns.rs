//! Reading records with hickory's lower-level decoders, and policy on EDNS option payloads.
//!
//! [`read_item`] mirrors hickory's `Record::read` with hickory's own pieces (`Name::read`,
//! `BinDecoder`, `RData::read`), except that an OPT record's options are checked here as raw
//! option TLVs instead of going through hickory's `OPT` type: that keeps a query's OPT
//! allocation-free (build-and-test.md §4) and refuses malformed option lists, which hickory's
//! `OPT` decoder silently empties.
//!
//! Where hickory reads data that isn't in its type's format, [`read_item`] refuses the record
//! itself, in whatever section it is and whether or not the scrub would keep it (edge.md §7 step
//! 1, "the formats of the types it knows"): empty data for a type that needs data, an empty TXT,
//! a type bitmap (NSEC, NSEC3, CSYNC) that breaks its framing, and SVCB/HTTPS parameters RFC 9460
//! forbids ([`crate::svcb`]).
//!
//! Records with a type bitmap are checked here and kept as bytes, never read into a list of the types
//! the bitmap names: one record can name 65,536, and a query's records are read before the first
//! limit.

use std::ops::Range;

use hickory_proto::rr::rdata::{HTTPS, NULL};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder, Restrict};

use crate::types::rtype;
use crate::wire::get_u16;

/// One record read from a message. Returned by value and matched at once, so the size
/// difference between the variants costs nothing worth an allocation per record.
#[expect(
    clippy::large_enum_variant,
    reason = "returned by value and matched at once: boxing would allocate per record"
)]
pub(crate) enum Item {
    Record(ReadRecord),
    Opt(OptRecord),
}

/// A non-OPT record as hickory decoded it, with the wire fields policy needs.
pub(crate) struct ReadRecord {
    pub rec: Record,
    pub rtype: u16,
    pub class: u16,
}

/// An OPT pseudo-record (RFC 6891 §6.1.2). `options` indexes the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OptRecord {
    pub udp: u16,
    pub ext_rcode: u8,
    pub version: u8,
    pub flags: u16,
    pub options: Range<usize>,
    pub count: u16,
}

impl OptRecord {
    pub(crate) fn do_bit(&self) -> bool {
        self.flags & 0x8000 != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ItemError {
    /// The record's owner name or fixed fields can't be decoded, or its length runs past the
    /// message: what follows can't be read either.
    Decode,
    /// The record's data isn't in its type's format, though its length fits the message.
    BadRdata,
    /// An OPT record whose owner isn't the root, or whose options don't exactly fill its data.
    MalformedOpt,
    /// An SVCB or HTTPS record hickory decoded whose parameters RFC 9460 forbids (§2.2: the
    /// record is malformed), such as a `port` with bytes past its value.
    BadSvcb,
}

/// Reads one record at the decoder's position.
pub(crate) fn read_item(dec: &mut BinDecoder<'_>) -> Result<Item, ItemError> {
    let name = Name::read(dec).map_err(|_| ItemError::Decode)?;
    let rtype = read_u16(dec)?;
    let class = read_u16(dec)?;
    let ttl = dec
        .read_u32()
        .map_err(|_| ItemError::Decode)?
        .unverified(/*any u32*/);
    let rdlen = read_u16(dec)?;
    if usize::from(rdlen) > dec.len() {
        return Err(ItemError::Decode);
    }
    if rtype == rtype::OPT {
        if !name.is_root() {
            return Err(ItemError::MalformedOpt);
        }
        let start = dec.index();
        let data = dec
            .read_slice(usize::from(rdlen))
            .map_err(|_| ItemError::Decode)?
            .unverified(/*walked below*/);
        let count = count_options(data).ok_or(ItemError::MalformedOpt)?;
        let [ext_rcode, version, f0, f1] = ttl.to_be_bytes();
        return Ok(Item::Opt(OptRecord {
            udp: class,
            ext_rcode,
            version,
            flags: u16::from_be_bytes([f0, f1]),
            options: start..start.saturating_add(usize::from(rdlen)),
            count,
        }));
    }
    let record_type = RecordType::from(rtype);
    // hickory's `Record::read` takes empty RDATA as RFC 2136's "no data" form for any type,
    // skipping the type's format. Outside UPDATE that's malformed wherever the type's own
    // decoder refuses empty data (an A, a DS, a CNAME, …), so it is refused here; types whose
    // empty form is valid (NULL, unknown types) keep hickory's representation.
    let rdata_at = dec.index();
    let alias = if matches!(rtype, rtype::SVCB | rtype::HTTPS) {
        let at = u16::try_from(rdata_at).map_err(|_| ItemError::Decode)?;
        let raw = dec
            .clone(at)
            .read_slice(usize::from(rdlen))
            .map_err(|_| ItemError::Decode)?
            .unverified(/*checked by svcb::alias*/);
        crate::svcb::is_alias_rdata(raw).then_some(raw)
    } else {
        None
    };
    let rdata = if matches!(rtype, rtype::NSEC | rtype::NSEC3 | rtype::CSYNC) {
        bitmap_rdata(dec, rtype, usize::from(rdlen))?
    } else if let Some(raw) = alias {
        // AliasMode: its structure is checked and its bytes kept as received, never handed to
        // hickory's parameter decoder (RFC 9460 §2.4.2; crate::svcb).
        match crate::svcb::alias(raw) {
            Ok(_) => {}
            Err(crate::svcb::AliasError::Malformed) => return Err(ItemError::BadRdata),
            Err(crate::svcb::AliasError::Compressed) => return Err(ItemError::BadSvcb),
        }
        let data = raw.to_vec();
        dec.read_slice(usize::from(rdlen))
            .map_err(|_| ItemError::Decode)?;
        RData::Unknown {
            code: record_type,
            rdata: NULL::with(data),
        }
    } else if rdlen == 0 {
        // RFC 1035 §3.3.14: TXT data is one or more character strings.
        if rtype == rtype::TXT {
            return Err(ItemError::BadRdata);
        }
        let empty: [u8; 0] = [];
        let mut d = BinDecoder::new(&empty);
        RData::read(&mut d, record_type, Restrict::new(0)).map_err(|_| ItemError::BadRdata)?;
        RData::Update0(record_type)
    } else {
        match RData::read(dec, record_type, Restrict::new(rdlen)) {
            Ok(d) => d,
            Err(_) if rtype == rtype::NSEC3PARAM => {
                let at = u16::try_from(rdata_at).map_err(|_| ItemError::Decode)?;
                let mut raw = dec.clone(at);
                let data = raw
                    .read_slice(usize::from(rdlen))
                    .map_err(|_| ItemError::Decode)?
                    .unverified(/*checked by nsec3param_unknown_values*/);
                let opaque = nsec3param_unknown_values(data).ok_or(ItemError::BadRdata)?;
                *dec = raw;
                opaque
            }
            Err(_) => return Err(ItemError::BadRdata),
        }
    };
    if let RData::SVCB(s) | RData::HTTPS(HTTPS(s)) = &rdata {
        let at = u16::try_from(rdata_at).map_err(|_| ItemError::Decode)?;
        let raw = dec
            .clone(at)
            .read_slice(usize::from(rdlen))
            .map_err(|_| ItemError::Decode)?
            .unverified(/*compared with hickory's re-encoding*/);
        if !crate::svcb::check(s, raw) {
            return Err(ItemError::BadSvcb);
        }
    }
    let mut rec = Record::from_rdata(name, ttl, rdata);
    rec.dns_class = DNSClass::from(class);
    Ok(Item::Record(ReadRecord { rec, rtype, class }))
}

/// NSEC3PARAM data hickory refused only for its hash algorithm or flags, kept as opaque bytes.
/// hickory 0.26 knows only hash algorithm 1 and refuses undefined flag bits, but a validator
/// ignores such records (RFC 5155 §8.1, §8.2, §4.1.2) and a forwarder passes them through (RFC
/// 3597). The format is still checked: a copy with algorithm 1 and no flags must decode, filling
/// the data exactly, so data refused for its format is refused again. The data holds no names, so
/// the bytes are safe to copy. `None` when the data is malformed.
fn nsec3param_unknown_values(data: &[u8]) -> Option<RData> {
    let mut copy = data.to_vec();
    *copy.first_mut()? = 1;
    *copy.get_mut(1)? = 0;
    let len = u16::try_from(copy.len()).ok()?;
    let mut d = BinDecoder::new(&copy);
    RData::read(&mut d, RecordType::NSEC3PARAM, Restrict::new(len)).ok()?;
    if !d.is_empty() {
        return None;
    }
    Some(RData::Unknown {
        code: RecordType::NSEC3PARAM,
        rdata: NULL::with(data.to_vec()),
    })
}

/// Reads the `rdlen` bytes of an NSEC, NSEC3 or CSYNC record's data at the decoder's position and
/// checks its type bitmap's framing ([`type_bitmap_ok`]). NSEC3's hash algorithm and flags may have
/// any value: a validator ignores a record whose values it doesn't know (RFC 5155 §8.1, §8.2), and
/// a forwarder passes it through. The bytes are kept as received, except that an NSEC's next name
/// is written out if it was compressed, which RFC 4034 §4.1.1 forbids: a pointer would point into
/// the upstream's message.
fn bitmap_rdata(dec: &mut BinDecoder<'_>, rtype: u16, rdlen: usize) -> Result<RData, ItemError> {
    let start = dec.index();
    let mut data = Vec::new();
    if rtype == rtype::NSEC {
        let next = Name::read(dec).map_err(|_| ItemError::BadRdata)?;
        data.reserve(rdlen);
        for label in next.iter() {
            data.push(u8::try_from(label.len()).map_err(|_| ItemError::BadRdata)?);
            data.extend_from_slice(label);
        }
        data.push(0);
    }
    let rest = rdlen
        .checked_sub(dec.index().saturating_sub(start))
        .ok_or(ItemError::BadRdata)?;
    let rest = dec
        .read_slice(rest)
        .map_err(|_| ItemError::BadRdata)?
        .unverified(/*checked below*/);
    let bitmap = match rtype {
        rtype::NSEC => Some(rest),
        // Hash algorithm, flags and iterations (4 bytes), then the salt and the hash, each after
        // its length.
        rtype::NSEC3 => rest.get(4..).and_then(after_counted).and_then(after_counted),
        // CSYNC (RFC 7477 §2.1.1): the serial and the flags. An undefined flag in their low byte is
        // refused.
        _ => rest
            .split_at_checked(6)
            .and_then(|(head, bitmap)| matches!(head, [.., 0..=3]).then_some(bitmap)),
    };
    if !bitmap.is_some_and(type_bitmap_ok) {
        return Err(ItemError::BadRdata);
    }
    data.extend_from_slice(rest);
    Ok(RData::Unknown {
        code: RecordType::from(rtype),
        rdata: NULL::with(data),
    })
}

/// What follows a field that starts with its length in one byte.
fn after_counted(data: &[u8]) -> Option<&[u8]> {
    let (len, rest) = data.split_first()?;
    rest.get(usize::from(*len)..)
}

/// RFC 4034 §4.1.2 / RFC 5155 §3.2.1: a type bitmap is window blocks in increasing order, each
/// with a length of 1 to 32 that its bytes fill exactly.
fn type_bitmap_ok(bitmap: &[u8]) -> bool {
    let mut rest = bitmap;
    let mut last: Option<u8> = None;
    while let [window, blen, tail @ ..] = rest {
        let blen = usize::from(*blen);
        if blen == 0 || blen > 32 || last.is_some_and(|l| *window <= l) || tail.len() < blen {
            return false;
        }
        last = Some(*window);
        rest = tail.get(blen..).unwrap_or(&[]);
    }
    rest.is_empty()
}

fn read_u16(dec: &mut BinDecoder<'_>) -> Result<u16, ItemError> {
    Ok(dec
        .read_u16()
        .map_err(|_| ItemError::Decode)?
        .unverified(/*any u16*/))
}

/// Counts the option TLVs in OPT data; `None` unless they fill it exactly (RFC 6891 §6.1.2).
fn count_options(data: &[u8]) -> Option<u16> {
    let mut dec = BinDecoder::new(data);
    let mut n: u16 = 0;
    while !dec.is_empty() {
        let _code = dec.read_u16().ok()?;
        let len = dec.read_u16().ok()?.unverified(/*bounded by read_slice*/);
        dec.read_slice(usize::from(len)).ok()?;
        n = n.checked_add(1)?;
    }
    Some(n)
}

/// The options of an OPT record as `(code, payload)` pairs. Built only over option data whose
/// TLVs were checked to fill it exactly.
#[derive(Clone, Debug)]
pub struct EdnsOptions<'m> {
    rest: &'m [u8],
}

impl<'m> EdnsOptions<'m> {
    pub(crate) fn new(checked: &'m [u8]) -> Self {
        Self { rest: checked }
    }

    pub(crate) fn empty() -> Self {
        Self { rest: &[] }
    }
}

impl<'m> Iterator for EdnsOptions<'m> {
    type Item = (u16, &'m [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let code = get_u16(self.rest, 0)?;
        let len = usize::from(get_u16(self.rest, 2)?);
        let end = len.checked_add(4)?;
        let payload = self.rest.get(4..end)?;
        self.rest = self.rest.get(end..)?;
        Some((code, payload))
    }
}

/// An Extended DNS Error option payload (RFC 8914 §2): INFO-CODE and EXTRA-TEXT. `None` when
/// the payload is shorter than the INFO-CODE.
pub(crate) fn parse_ede(payload: &[u8]) -> Option<(u16, &[u8])> {
    Some((get_u16(payload, 0)?, payload.get(2..)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_iterate_and_count() {
        let data = [0, 10, 0, 2, 0xAA, 0xBB, 0, 12, 0, 0];
        assert_eq!(count_options(&data), Some(2));
        let v: Vec<_> = EdnsOptions::new(&data).collect();
        assert_eq!(v, vec![(10, &[0xAA, 0xBB][..]), (12, &[][..])]);
        assert_eq!(count_options(&[0, 10, 0, 3, 1]), None);
        assert_eq!(count_options(&[0, 10, 0]), None);
        assert_eq!(count_options(&[]), Some(0));
    }

    #[test]
    fn ede_payload() {
        assert_eq!(parse_ede(&[0, 15, b'h', b'i']), Some((15, &b"hi"[..])));
        assert_eq!(parse_ede(&[0, 3]), Some((3, &b""[..])));
        assert_eq!(parse_ede(&[0]), None);
    }
}
