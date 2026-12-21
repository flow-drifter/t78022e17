//! Content-based feed format detection, confirmed-format compatibility checks, and defanged-query
//! normalization shared by feed discovery, ingestion, and entry search.

use std::io::{self, BufRead, Cursor, Read};

use serde::{Deserialize, Serialize};

use crate::classify::{self, Item, Line};
use crate::formats::{DEFAULT_MAX_LINE_LEN, Format};
use crate::ip::IpRange;
use crate::name::RuleName;
use crate::suricata::parse_original_signature;

/// Maximum sample bytes inspected during format detection or compatibility verification.
pub const MAX_DETECT_BYTES: usize = 256 * 1024;
/// Maximum non-empty, non-comment lines examined in a line-based sample.
const MAX_SAMPLE_LINES: usize = 500;

/// Result of inspecting feed content to determine its format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectOutcome {
    /// Unambiguously identified as one supported format.
    Detected(Format),
    /// No non-empty, non-comment rule lines were found.
    Empty,
    /// Multiple supported formats match cleanly; requires explicit operator selection.
    Ambiguous,
    /// Input does not match any supported feed format (e.g. HTML error page or binary data).
    Unrecognized,
}

/// Content-based detection result with candidate formats.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    pub outcome: DetectOutcome,
    pub candidates: Vec<Format>,
}

impl Detection {
    pub fn detected_format(&self) -> Option<Format> {
        match self.outcome {
            DetectOutcome::Detected(f) => Some(f),
            _ => None,
        }
    }

    pub fn is_ambiguous(&self) -> bool {
        matches!(self.outcome, DetectOutcome::Ambiguous)
    }

    /// Narrows a content-based detection result to formats supported by the source module.
    ///
    /// Empty and unrecognized files stay unchanged; supported detections stay detected;
    /// unsupported detections become unrecognized; ambiguous candidate lists are intersected with
    /// `allowed` so a single remaining candidate resolves to `Detected(only)`.
    pub fn constrain(self, allowed: &[Format]) -> Self {
        match self.outcome {
            DetectOutcome::Empty => Self {
                outcome: DetectOutcome::Empty,
                candidates: Vec::new(),
            },
            DetectOutcome::Unrecognized => unrecognized(),
            DetectOutcome::Detected(fmt) => {
                if allowed.contains(&fmt) {
                    detected(fmt)
                } else {
                    unrecognized()
                }
            }
            DetectOutcome::Ambiguous => {
                let mut kept = Vec::new();
                for fmt in self.candidates {
                    if allowed.contains(&fmt) && !kept.contains(&fmt) {
                        kept.push(fmt);
                    }
                }
                match kept.as_slice() {
                    [only] => detected(*only),
                    [] => unrecognized(),
                    _ => Self {
                        outcome: DetectOutcome::Ambiguous,
                        candidates: kept,
                    },
                }
            }
        }
    }
}

fn looks_binary(sample: &[u8]) -> bool {
    let check = sample.get(..sample.len().min(8192)).unwrap_or(sample);
    check.contains(&0)
}

fn looks_html_or_xml(text: &str) -> bool {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    let prefix: String = trimmed.chars().take(64).collect();
    let lower = prefix.to_ascii_lowercase();
    lower.starts_with("<!doctype html")
        || lower.starts_with("<html")
        || lower.starts_with("<?xml")
        || lower.starts_with("<head")
        || lower.starts_with("<body")
}

fn is_valid_misp_json(bytes: &[u8]) -> bool {
    crate::misp::is_valid_warninglist(Cursor::new(bytes), DEFAULT_MAX_LINE_LEN).unwrap_or(false)
}

fn is_hosts_mapping_line(line: &str) -> bool {
    let body = line.split('#').next().unwrap_or("").trim();
    let mut parts = body.split_whitespace();
    let Some(first) = parts.next() else {
        return false;
    };
    if first.parse::<std::net::IpAddr>().is_err() {
        return false;
    }
    let Some(second) = parts.next() else {
        return false;
    };
    RuleName::parse(second).is_ok()
}

fn is_plain_entry_line(line: &str) -> bool {
    let body = line.split(['#', '!', ';']).next().unwrap_or("").trim();
    if body.is_empty() || body.contains(char::is_whitespace) {
        return false;
    }
    is_plain_token(body)
}

/// One Plain value: an address, a range, or a name (maybe after `*.` or `.`).
fn is_plain_token(token: &str) -> bool {
    if IpRange::parse(token).is_some() {
        return true;
    }
    let name = token
        .strip_prefix("*.")
        .or_else(|| token.strip_prefix('.'))
        .unwrap_or(token);
    RuleName::parse(name).is_ok()
}

fn is_plain_cidr_or_range(line: &str) -> bool {
    let body = line.split(['#', '!', ';']).next().unwrap_or("").trim();
    if body.is_empty() || body.contains(char::is_whitespace) {
        return false;
    }
    (body.contains('/') || body.contains('-')) && IpRange::parse(body).is_some()
}

fn has_adblock_only_syntax(line: &str) -> bool {
    line.starts_with("||")
        || line.starts_with("@@")
        || line.starts_with('|')
        || (line.starts_with('/') && line.ends_with('/'))
        || line.contains('^')
        || line.contains("##")
        || line.contains("#@#")
        || line.contains("#?#")
        || line.contains('$')
        || (line.contains('*') && !is_plain_entry_line(line))
}

/// The value of a Plain line, as the Plain parser reads it: its first token, when any later token
/// is a comment (starts with `#`, `;` or `!`) and the value is a Plain entry.
fn plain_value(line: &str) -> Option<&str> {
    let mut tokens = line.split_whitespace();
    let value = tokens.next()?;
    let rest_is_comment = tokens.next().is_none_or(|t| t.starts_with(['#', ';', '!']));
    (rest_is_comment && is_plain_token(value)).then_some(value)
}

/// [`has_adblock_only_syntax`] on a Hosts or Plain line without the inline comment its parser
/// drops: a Hosts line ends at its first `#`, a Plain line is its [`plain_value`]. Other lines,
/// Adblock regex rules among them, are checked whole.
fn has_adblock_only_syntax_outside_comments(line: &str) -> bool {
    let body = if is_hosts_mapping_line(line) {
        line.split('#').next().unwrap_or("")
    } else {
        plain_value(line).unwrap_or(line)
    };
    has_adblock_only_syntax(body)
}

/// A `####` banner: only `#`s, which no list means as a rule (as a cosmetic rule its selector would
/// be `#`s).
fn is_hash_banner(line: &str) -> bool {
    line.len() >= 2 && line.bytes().all(|b| b == b'#')
}

/// A `## heading` line: `#`s, a space and words, a comment in Hosts, Plain and Suricata lists.
/// After `##` it may be a cosmetic rule with a type selector, so it holds no selector syntax
/// (`## div.ad` is a rule); after `###` it can't be one. `##.ad`, `###ad` and `## .ad` are never
/// headings.
fn is_hash_heading(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("##") else {
        return false;
    };
    let words = rest.trim_start_matches('#');
    let deep = words.len() < rest.len();
    let Some(text) = words.strip_prefix(char::is_whitespace).map(str::trim_start) else {
        return false;
    };
    text.starts_with(char::is_alphanumeric)
        && (deep || !text.contains(['.', '#', '[', '>', '~', '+', '*', '=']))
}

fn has_adblock_header(line: &str) -> bool {
    let trimmed = line.trim();
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("[adblock") || lower.starts_with("! syntax: adblock")
}

fn is_comment_or_blank(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return true;
    }
    if t.starts_with("##") || t.starts_with("#@#") || t.starts_with("#?#") || t.starts_with("#$#") {
        return false;
    }
    t.starts_with('#')
        || t.starts_with('!')
        || t.starts_with(';')
        || t.starts_with("[Adblock")
        || t.starts_with("[adblock")
}

#[derive(Default)]
struct LineStats {
    adblock_header: bool,
    rule_lines: usize,
    suricata_ok: usize,
    hosts_ok: usize,
    plain_ok: usize,
    plain_cidr: usize,
    adblock_ok: usize,
    adblock_distinct: usize,
    had_picket_export_format: Option<Format>,
    /// [`is_hash_heading`] lines seen.
    headings: usize,
}

impl LineStats {
    fn pct(&self, n: usize) -> usize {
        n.saturating_mul(100).checked_div(self.rule_lines).unwrap_or(0)
    }
}

fn decode_sample_text(trimmed_bytes: &[u8]) -> Option<&str> {
    let sample_len = trimmed_bytes.len().min(MAX_DETECT_BYTES);
    let sample_slice = trimmed_bytes.get(..sample_len).unwrap_or(trimmed_bytes);
    match std::str::from_utf8(sample_slice) {
        Ok(s) => Some(s),
        // Only trim an incomplete multi-byte UTF-8 sequence split at the sample cut; any actual
        // invalid UTF-8 byte sequence (`error_len().is_some()`) or empty valid prefix is
        // unrecognized (never `Empty`).
        Err(e) if e.error_len().is_none() && e.valid_up_to() > 0 => sample_slice
            .get(..e.valid_up_to())
            .and_then(|s| std::str::from_utf8(s).ok()),
        Err(_) => None,
    }
}

fn parse_export_format_header(trimmed: &str) -> Option<Format> {
    let rest = trimmed
        .strip_prefix("! format:")
        .or_else(|| trimmed.strip_prefix("# format:"))?;
    match rest.trim() {
        "adblock" => Some(Format::Adblock),
        "hosts" => Some(Format::Hosts),
        "plain" => Some(Format::Plain),
        "suricata" => Some(Format::Suricata),
        "misp-warninglist" => Some(Format::MispWarninglist),
        _ => None,
    }
}

/// Counts the sample's lines, skipping [`is_hash_banner`] lines; `headings_are_comments` skips
/// [`is_hash_heading`] lines too.
fn scan_line_stats(text: &str, headings_are_comments: bool) -> LineStats {
    let mut s = LineStats::default();
    for raw in text.lines() {
        let trimmed = raw.trim();
        if let Some(fmt) = parse_export_format_header(trimmed) {
            s.had_picket_export_format = Some(fmt);
        }
        if has_adblock_header(trimmed) {
            s.adblock_header = true;
        }
        if is_comment_or_blank(trimmed) || is_hash_banner(trimmed) {
            continue;
        }
        if is_hash_heading(trimmed) {
            s.headings = s.headings.saturating_add(1);
            if headings_are_comments {
                continue;
            }
        }
        s.rule_lines = s.rule_lines.saturating_add(1);
        if parse_original_signature(trimmed).is_some() {
            s.suricata_ok = s.suricata_ok.saturating_add(1);
        }
        if is_hosts_mapping_line(trimmed) {
            s.hosts_ok = s.hosts_ok.saturating_add(1);
        }
        if is_plain_entry_line(trimmed) {
            s.plain_ok = s.plain_ok.saturating_add(1);
            if is_plain_cidr_or_range(trimmed) {
                s.plain_cidr = s.plain_cidr.saturating_add(1);
            }
        }
        if has_adblock_only_syntax_outside_comments(trimmed) {
            s.adblock_distinct = s.adblock_distinct.saturating_add(1);
        }
        if let Line::Items(items) = classify::classify_adblock_line(trimmed, false)
            && !items.is_empty()
            && items.iter().all(|i| !matches!(i, Item::Error(_)))
        {
            s.adblock_ok = s.adblock_ok.saturating_add(1);
        }
        if s.rule_lines >= MAX_SAMPLE_LINES {
            break;
        }
    }
    s
}

fn detected(fmt: Format) -> Detection {
    Detection {
        outcome: DetectOutcome::Detected(fmt),
        candidates: vec![fmt],
    }
}

fn unrecognized() -> Detection {
    Detection {
        outcome: DetectOutcome::Unrecognized,
        candidates: Vec::new(),
    }
}

fn classify_line_stats(s: &LineStats) -> Detection {
    if s.rule_lines == 0 {
        return Detection {
            outcome: DetectOutcome::Empty,
            candidates: Vec::new(),
        };
    }
    // 1. Suricata rules: distinct 7-field header + (...) options + sid.
    if s.suricata_ok > 0 && s.pct(s.suricata_ok) >= 80 {
        return detected(Format::Suricata);
    }
    // 2. Explicit Adblock syntax or Adblock header with valid Adblock lines.
    if (s.adblock_distinct > 0 || s.adblock_header) && s.pct(s.adblock_ok) >= 80 && s.suricata_ok == 0 {
        return detected(Format::Adblock);
    }
    // 3. Hosts file: `IP hostname` pairs without Adblock syntax.
    if s.hosts_ok > 0 && s.pct(s.hosts_ok) >= 80 && s.adblock_distinct == 0 && s.suricata_ok == 0 {
        return detected(Format::Hosts);
    }
    // 4. Explicit Picket export format header (e.g. exported plain list).
    if let Some(fmt) = s.had_picket_export_format {
        let count = match fmt {
            Format::Plain => s.plain_ok,
            Format::Hosts => s.hosts_ok,
            Format::Adblock => s.adblock_ok,
            Format::Suricata => s.suricata_ok,
            Format::MispWarninglist => 0,
        };
        if s.pct(count) >= 80 {
            return detected(fmt);
        }
    }
    // 4a. Plain IP/CIDR lists (CIDRs/ranges are unambiguous Plain, not Adblock).
    if s.plain_cidr > 0 && s.pct(s.plain_ok) >= 80 && s.adblock_distinct == 0 && s.suricata_ok == 0 {
        return detected(Format::Plain);
    }
    // 5. Bare domains / IP lines with no Adblock markers: valid as Plain AND as Adblock -> Ambiguous.
    if s.plain_ok > 0 && s.pct(s.plain_ok) >= 80 {
        return Detection {
            outcome: DetectOutcome::Ambiguous,
            candidates: vec![Format::Plain, Format::Adblock],
        };
    }
    // 6. Mixed lines matching multiple formats partially -> Ambiguous if any two formats partially match.
    let cands: Vec<Format> = [
        (Format::Adblock, s.adblock_ok),
        (Format::Hosts, s.hosts_ok),
        (Format::Plain, s.plain_ok),
        (Format::Suricata, s.suricata_ok),
    ]
    .into_iter()
    .filter(|(_, count)| s.pct(*count) >= 50)
    .map(|(fmt, _)| fmt)
    .collect();
    match cands.as_slice() {
        [only] => detected(*only),
        [] => unrecognized(),
        _ => Detection {
            outcome: DetectOutcome::Ambiguous,
            candidates: cands,
        },
    }
}

/// Detects the feed format from raw file bytes (or a prefix sample up to [`MAX_DETECT_BYTES`]).
///
/// Covers Adblock, Hosts, Plain, Suricata, MISP warninglist, empty, ambiguous, and unrecognized
/// inputs. Bare domain/IP lists without Adblock headers or syntax are reported as `Ambiguous`
/// (candidates: `[Plain, Adblock]`) so the operator explicitly confirms whether the file should
/// be read as Plain or Adblock.
pub fn detect_format(bytes: &[u8]) -> Detection {
    if bytes.is_empty() {
        return Detection {
            outcome: DetectOutcome::Empty,
            candidates: Vec::new(),
        };
    }
    if looks_binary(bytes) {
        return unrecognized();
    }
    // Check MISP JSON using the streaming warninglist validator.
    let trimmed_bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if let Some(b'{') = trimmed_bytes.iter().copied().find(|b| !b.is_ascii_whitespace()) {
        return if is_valid_misp_json(trimmed_bytes) {
            detected(Format::MispWarninglist)
        } else {
            unrecognized()
        };
    }
    let Some(text) = decode_sample_text(trimmed_bytes) else {
        return unrecognized();
    };
    if looks_html_or_xml(text) {
        return unrecognized();
    }
    // `## heading` lines are comments unless the list says it is Adblock or the other lines are
    // unrecognized; then they are cosmetic rules.
    let stats = scan_line_stats(text, true);
    let adblock = stats.adblock_header || stats.had_picket_export_format == Some(Format::Adblock);
    let other_lines = classify_line_stats(&stats);
    if stats.headings == 0 || (!adblock && other_lines.outcome != DetectOutcome::Unrecognized) {
        return other_lines;
    }
    classify_line_stats(&scan_line_stats(text, false))
}

/// Detects the feed format from a reopenable stream without truncating large MISP JSON files.
///
/// Line-based formats are inspected on a prefix of up to [`MAX_DETECT_BYTES`]; JSON objects larger
/// than [`MAX_DETECT_BYTES`] are validated in one streaming pass over the complete file with
/// [`crate::misp::is_valid_warninglist`].
pub fn detect_format_reader<R, O>(mut open: O) -> io::Result<Detection>
where
    R: BufRead,
    O: FnMut() -> io::Result<R>,
{
    let mut sample = Vec::new();
    {
        let reader = open()?;
        reader
            .take((MAX_DETECT_BYTES + 1) as u64)
            .read_to_end(&mut sample)?;
    }
    if sample.len() <= MAX_DETECT_BYTES {
        return Ok(detect_format(&sample));
    }
    if looks_binary(&sample) {
        return Ok(Detection {
            outcome: DetectOutcome::Unrecognized,
            candidates: Vec::new(),
        });
    }
    let trimmed = sample.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&sample);
    if trimmed.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'{') {
        let reader = open()?;
        return Ok(
            if crate::misp::is_valid_warninglist(reader, DEFAULT_MAX_LINE_LEN)? {
                Detection {
                    outcome: DetectOutcome::Detected(Format::MispWarninglist),
                    candidates: vec![Format::MispWarninglist],
                }
            } else {
                Detection {
                    outcome: DetectOutcome::Unrecognized,
                    candidates: Vec::new(),
                }
            },
        );
    }
    Ok(detect_format(sample.get(..MAX_DETECT_BYTES).unwrap_or(&sample)))
}

fn compatibility_of(expected: Format, det: Detection) -> Result<(), String> {
    match det.outcome {
        DetectOutcome::Empty => Ok(()),
        DetectOutcome::Detected(got) if got == expected => Ok(()),
        // Adblock natively parses hosts lines and bare domains too.
        DetectOutcome::Detected(Format::Hosts) if expected == Format::Adblock => Ok(()),
        DetectOutcome::Ambiguous if det.candidates.contains(&expected) => Ok(()),
        DetectOutcome::Detected(got) => Err(format!(
            "downloaded content looks like {} instead of confirmed format {}",
            format_name(got),
            format_name(expected)
        )),
        DetectOutcome::Ambiguous => Err(format!(
            "downloaded content is ambiguous and does not match confirmed format {}",
            format_name(expected)
        )),
        DetectOutcome::Unrecognized => Err(format!(
            "downloaded content is not a valid {} list",
            format_name(expected)
        )),
    }
}

/// Checks whether a downloaded file sample is compatible with a feed's confirmed `expected` format.
///
/// Empty downloads return `Ok(())` so the normal `min_entries` gate decides them. Downloads that
/// clearly belong to another format (or are HTML/binary/unrecognized) return `Err(reason)` so
/// ingestion rejects them without replacing active data.
pub fn check_compatible(expected: Format, bytes: &[u8]) -> Result<(), String> {
    compatibility_of(expected, detect_format(bytes))
}

/// Streaming variant of [`check_compatible`] that validates full JSON files larger than
/// [`MAX_DETECT_BYTES`].
pub fn check_compatible_reader<R, O>(expected: Format, open: O) -> io::Result<Result<(), String>>
where
    R: BufRead,
    O: FnMut() -> io::Result<R>,
{
    Ok(compatibility_of(expected, detect_format_reader(open)?))
}

fn format_name(f: Format) -> &'static str {
    match f {
        Format::Adblock => "adblock",
        Format::Hosts => "hosts",
        Format::Plain => "plain",
        Format::Suricata => "suricata",
        Format::MispWarninglist => "misp-warninglist",
    }
}

/// Normalizes a defanged indicator or query string (`[.]`, `(.)`, `{.}`, `[:]`, `hxxp://`,
/// `hxxps://`, `[at]`) into its canonical literal form for search matching.
pub fn refang(input: &str) -> String {
    let mut s = input.to_ascii_lowercase();
    for (from, to) in [
        ("hxxps://", "https://"),
        ("hxxp://", "http://"),
        ("hxxps[:]", "https:"),
        ("hxxp[:]", "http:"),
        ("[.]", "."),
        ("(.)", "."),
        ("{.}", "."),
        ("[:]", ":"),
        ("(:)", ":"),
        ("[at]", "@"),
        ("(@)", "@"),
    ] {
        if s.contains(from) {
            s = s.replace(from, to);
        }
    }
    s
}

/// True when `haystack` contains `query` either literally (ASCII case-insensitive) or after
/// refanging defanged notation (`evil[.]example`, `1[.]2[.]3[.]4`, `hxxp://...`).
pub fn matches_literal_or_defanged(haystack: &str, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let hay = haystack.to_ascii_lowercase();
    let literal = query.to_ascii_lowercase();
    if hay.contains(&literal) {
        return true;
    }
    let refanged = refang(query);
    refanged != literal && hay.contains(&refanged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_all_supported_formats_empty_ambiguous_and_unrecognized() {
        assert_eq!(detect_format(b"").outcome, DetectOutcome::Empty);
        assert_eq!(
            detect_format(b"# just comments\n! another\n\n").outcome,
            DetectOutcome::Empty
        );

        assert_eq!(
            detect_format(b"! Title: Test\n||ads.example.com^\n@@||good.example.com^\n").outcome,
            DetectOutcome::Detected(Format::Adblock)
        );
        assert_eq!(
            detect_format(b"# hosts\n0.0.0.0 bad.example.com\n127.0.0.1 evil.example.com\n").outcome,
            DetectOutcome::Detected(Format::Hosts)
        );
        assert_eq!(
            detect_format(
                b"alert dns $HOME_NET any -> any any (msg:\"test\"; dns.query; content:\"bad.example\"; sid:1001; rev:1;)\n"
            )
            .outcome,
            DetectOutcome::Detected(Format::Suricata)
        );
        assert_eq!(
            detect_format(br#"{"name":"Test","type":"hostname","list":["example.com"]}"#).outcome,
            DetectOutcome::Detected(Format::MispWarninglist)
        );
        // Bare domains are ambiguous between Plain and Adblock.
        let amb = detect_format(b"bad.example.com\nevil.example.org\n");
        assert_eq!(amb.outcome, DetectOutcome::Ambiguous);
        assert_eq!(amb.candidates, vec![Format::Plain, Format::Adblock]);

        // HTML error page and binary are unrecognized.
        assert_eq!(
            detect_format(b"<!DOCTYPE html><html><body>502 Bad Gateway</body></html>").outcome,
            DetectOutcome::Unrecognized
        );
        assert_eq!(
            detect_format(b"\x00\x01\x02\x03").outcome,
            DetectOutcome::Unrecognized
        );
    }

    #[test]
    fn compatibility_guards_confirmed_formats() {
        assert!(check_compatible(Format::Hosts, b"0.0.0.0 a.example\n").is_ok());
        assert!(check_compatible(Format::Hosts, b"||a.example^\n").is_err());
        assert!(check_compatible(Format::Hosts, b"<!DOCTYPE html><html></html>").is_err());
        assert!(check_compatible(Format::Plain, b"a.example\nb.example\n").is_ok());
        assert!(check_compatible(Format::Plain, b"*.a.example\n.b.example\nc.example\n").is_ok());
        assert!(check_compatible(Format::Plain, b"0.0.0.0 a.example\n").is_err());
        assert!(check_compatible(Format::Suricata, b"||a.example^\n").is_err());
        assert!(check_compatible(Format::MispWarninglist, b"a.example\n").is_err());
        assert!(check_compatible(Format::Adblock, b"").is_ok());
    }

    #[test]
    fn large_misp_warninglist_over_256kib_streams_for_detection_and_compatibility() {
        // Real MISP warninglists sort keys alphabetically so `"type"` appears AFTER `"list"`.
        let mut big = String::from("{\"description\":\"Big\",\"list\":[");
        let mut i = 0usize;
        while big.len() < MAX_DETECT_BYTES + 32 * 1024 {
            if i > 0 {
                big.push(',');
            }
            big.push_str(&format!("\"host-{i:06}.example.com\""));
            i += 1;
        }
        big.push_str("],\"name\":\"Big\",\"type\":\"hostname\",\"version\":1}");
        let bytes = big.into_bytes();
        assert!(bytes.len() > MAX_DETECT_BYTES);

        let det = detect_format_reader(|| Ok(Cursor::new(bytes.as_slice()))).unwrap();
        assert_eq!(det.outcome, DetectOutcome::Detected(Format::MispWarninglist));
        assert!(
            check_compatible_reader(Format::MispWarninglist, || Ok(Cursor::new(bytes.as_slice())))
                .unwrap()
                .is_ok()
        );
        assert!(
            check_compatible_reader(Format::Hosts, || Ok(Cursor::new(bytes.as_slice())))
                .unwrap()
                .is_err()
        );

        // A truncated/malformed >256 KiB JSON file is still unrecognized.
        let truncated = &bytes[..bytes.len() - 20];
        let bad = detect_format_reader(|| Ok(Cursor::new(truncated))).unwrap();
        assert_eq!(bad.outcome, DetectOutcome::Unrecognized);

        // UTF-8 BOM-prefixed MISP warninglist both detects AND parses cleanly with `parse_misp`.
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(&bytes);
        let bom_det = detect_format_reader(|| Ok(Cursor::new(with_bom.as_slice()))).unwrap();
        assert_eq!(bom_det.outcome, DetectOutcome::Detected(Format::MispWarninglist));
        let cfg = crate::formats::ParseConfig::new(
            Format::MispWarninglist,
            crate::formats::DomainsAs::Exact,
            picket_api::time::Timestamp::UNIX_EPOCH,
        );
        let stats = crate::misp::parse_misp(|| Ok(Cursor::new(with_bom.as_slice())), &cfg, |_| {}).unwrap();
        assert_eq!(stats.errors, 0);
        assert!(stats.entries.dns > 0);
    }

    #[test]
    fn invalid_utf8_is_unrecognized_and_plain_lists_with_bang_headers_stay_compatible() {
        // Invalid UTF-8 at byte 0 (without NUL) must be Unrecognized, never Empty.
        assert_eq!(
            detect_format(b"\xff\xfe\xfd").outcome,
            DetectOutcome::Unrecognized
        );
        assert!(check_compatible(Format::Hosts, b"\xff\xfe\xfd").is_err());

        // Large payload with invalid UTF-8 in the middle returns Unrecognized in linear time.
        let mut mid_bad = vec![b'a'; 128 * 1024];
        mid_bad.push(0xFF);
        mid_bad.extend(std::iter::repeat_n(b'b', 128 * 1024));
        assert_eq!(detect_format(&mid_bad).outcome, DetectOutcome::Unrecognized);

        // Plain domain list with `! Title:` / `! Expires:` headers stays Ambiguous([Plain, Adblock])
        // and passes `check_compatible(Format::Plain, ...)`.
        let plain_with_header = b"! Title: Domain Blocklist\n! Expires: 1 day\nbad1.example\nbad2.example\n";
        let det = detect_format(plain_with_header);
        assert_eq!(det.outcome, DetectOutcome::Ambiguous);
        assert_eq!(det.candidates, vec![Format::Plain, Format::Adblock]);
        assert!(check_compatible(Format::Plain, plain_with_header).is_ok());
        assert!(check_compatible(Format::Adblock, plain_with_header).is_ok());
    }

    #[test]
    fn hash_banners_headings_and_inline_comments_keep_hosts_and_plain_lists() {
        let hosts: [&[u8]; 5] = [
            b"####################\n0.0.0.0 foo.example\n",
            b"## Malware domains\n0.0.0.0 foo.example\n0.0.0.0 bar.example\n",
            b"0.0.0.0 foo.example ## phishing\n0.0.0.0 bar.example\n",
            b"0.0.0.0 foo.example # *note*\n",
            b"# picket-feed-export: 1\n# format: hosts\n#####\n0.0.0.0 foo.example # *note*\n",
        ];
        for sample in hosts {
            let text = String::from_utf8_lossy(sample);
            assert_eq!(detect_format(sample), detected(Format::Hosts), "{text}");
            assert!(check_compatible(Format::Hosts, sample).is_ok(), "{text}");
            assert!(check_compatible(Format::Adblock, sample).is_ok(), "{text}");
            let discovered = detect_format(sample).constrain(&[Format::Hosts, Format::Plain]);
            assert_eq!(discovered, detected(Format::Hosts), "{text}");
        }

        let plain: [&[u8]; 4] = [
            b"192.0.2.0/24 ; $tag\n198.51.100.0/24\n",
            b"192.0.2.0/24 # $actor\n",
            b"####################\n## Bad networks\n192.0.2.0/24\n198.51.100.7\n",
            b"! format: plain\n## Bad hosts\nbad.example ; $tag\n192.0.2.0/24 # $actor\n",
        ];
        for sample in plain {
            let text = String::from_utf8_lossy(sample);
            assert_eq!(detect_format(sample), detected(Format::Plain), "{text}");
            assert!(check_compatible(Format::Plain, sample).is_ok(), "{text}");
            let discovered = detect_format(sample).constrain(&[Format::Hosts, Format::Plain]);
            assert_eq!(discovered, detected(Format::Plain), "{text}");
            let lists = [Format::Adblock, Format::Hosts, Format::Plain];
            let constrained = detect_format(sample).constrain(&lists);
            assert_eq!(constrained, detected(Format::Plain), "{text}");
        }

        // A `## heading` among bare domains may be a heading or a cosmetic rule: ambiguous.
        let domains: &[u8] = b"## Malware domains\nbad.example\nevil.example ; $tag\n";
        let det = detect_format(domains);
        assert_eq!(det.outcome, DetectOutcome::Ambiguous);
        assert_eq!(det.candidates, vec![Format::Plain, Format::Adblock]);
        assert!(check_compatible(Format::Plain, domains).is_ok());
        assert!(check_compatible(Format::Adblock, domains).is_ok());
        assert_eq!(det.constrain(&[Format::Plain]), detected(Format::Plain));
    }

    #[test]
    fn banners_and_headings_alone_are_an_empty_list() {
        for sample in [
            &b"####################\n# Malware hosts - 0 entries\n####################\n"[..],
            b"# picket-feed-export: 1\n# format: hosts\n#####\n",
            b"! picket-feed-export: 1\n! format: plain\n## No entries\n",
            b"##\n# Empty hosts list\n",
        ] {
            let text = String::from_utf8_lossy(sample);
            assert_eq!(detect_format(sample).outcome, DetectOutcome::Empty, "{text}");
            for format in [Format::Hosts, Format::Plain, Format::Adblock] {
                assert!(check_compatible(format, sample).is_ok(), "{format:?} {text}");
            }
        }
    }

    #[test]
    fn adblock_cosmetic_and_regex_rules_with_comment_characters_stay_adblock() {
        let adblock: [&[u8]; 13] = [
            b"##.ad\n",
            b"## .ad\n",
            b"###ad\n",
            b"||ads.example^\n## .ad\n##.banner\n",
            b"example.com##div #ad\n",
            b"bad.example\n##.ad\n",
            b"/^[ #a-z]+\\.example$/\n/^ad[0-9]+\\./ # note\n",
            // Spaced cosmetic rules beside host rules or bare names aren't headings.
            b"! Title: Hybrid\n0.0.0.0 ads.example\n## .ad-banner\n## .sponsored\n## #popup\n",
            b"! Title: Custom\nads.example\ntracker.example\n## .ad-banner\n## .sponsored\n## #popup\n",
            b"! Title: Hybrid\n0.0.0.0 ads.example\n## div.ad-banner\n## iframe[src*=\"ads\"]\n",
            b"[Adblock Plus 2.0]\n## div\n## span\n",
            // A first token that isn't a Plain value doesn't make the rest of the line a comment.
            b"192.0.2.0/24#frag ; $tag\n",
            b"example.com#frag ; $third-party\n",
        ];
        for sample in adblock {
            let text = String::from_utf8_lossy(sample);
            assert_eq!(detect_format(sample), detected(Format::Adblock), "{text}");
            assert!(check_compatible(Format::Adblock, sample).is_ok(), "{text}");
            assert!(check_compatible(Format::Hosts, sample).is_err(), "{text}");
            assert!(check_compatible(Format::Plain, sample).is_err(), "{text}");
        }
    }

    #[test]
    fn literal_and_defanged_matching() {
        assert!(matches_literal_or_defanged("||evil.example.com^", "evil.example"));
        assert!(matches_literal_or_defanged(
            "||evil.example.com^",
            "evil[.]example[.]com"
        ));
        assert!(matches_literal_or_defanged("192.0.2.7", "192(.)0(.)2(.)7"));
        assert!(matches_literal_or_defanged(
            "http://bad.example/path",
            "hxxp://bad[.]example"
        ));
        assert!(!matches_literal_or_defanged(
            "||good.example.com^",
            "evil[.]example"
        ));
    }

    #[test]
    fn constrain_narrows_ambiguous_detection_to_module_formats_without_forcing_empty_or_invalid() {
        let misp_hostnames = b"# MISP event 11111111-1111-4111-8111-111111111111, converted by picket\n# picket-first-seen: 2025-02-01T10:20:30Z\nc2.evil.example\nbeacon.evil.example\n";
        let generic = detect_format(misp_hostnames);
        assert_eq!(generic.outcome, DetectOutcome::Ambiguous);
        assert_eq!(generic.candidates, vec![Format::Plain, Format::Adblock]);

        // Plain-only module (MISP) resolves hostname-only output to Plain.
        let misp_only = generic.clone().constrain(&[Format::Plain]);
        assert_eq!(misp_only.outcome, DetectOutcome::Detected(Format::Plain));
        assert_eq!(misp_only.candidates, vec![Format::Plain]);

        // Suricata + Plain module (Emerging Threats) also narrows Plain/Adblock ambiguity to Plain.
        let et_only = generic.clone().constrain(&[Format::Suricata, Format::Plain]);
        assert_eq!(et_only.outcome, DetectOutcome::Detected(Format::Plain));
        assert_eq!(et_only.candidates, vec![Format::Plain]);

        // Multi-format HTTP/GitHub source keeps genuine Plain/Adblock ambiguity.
        let all = [
            Format::Adblock,
            Format::Hosts,
            Format::Plain,
            Format::Suricata,
            Format::MispWarninglist,
        ];
        let multi = generic.constrain(&all);
        assert_eq!(multi.outcome, DetectOutcome::Ambiguous);
        assert_eq!(multi.candidates, vec![Format::Plain, Format::Adblock]);

        // Empty and unrecognized content never become Detected on single-format providers.
        let empty =
            detect_format(b"# MISP event 11111111-1111-4111-8111-111111111111, converted by picket\n")
                .constrain(&[Format::Plain]);
        assert_eq!(empty.outcome, DetectOutcome::Empty);
        assert!(empty.candidates.is_empty());

        let html = detect_format(b"<!DOCTYPE html><html>502</html>").constrain(&[Format::Plain]);
        assert_eq!(html.outcome, DetectOutcome::Unrecognized);
        assert!(html.candidates.is_empty());

        // A detected format the module does not support becomes Unrecognized.
        let hosts_on_plain = detect_format(b"0.0.0.0 bad.example\n").constrain(&[Format::Plain]);
        assert_eq!(hosts_on_plain.outcome, DetectOutcome::Unrecognized);
        assert!(hosts_on_plain.candidates.is_empty());

        // Ambiguous candidates outside `allowed` are dropped; 2+ remaining stay Ambiguous.
        let partial = Detection {
            outcome: DetectOutcome::Ambiguous,
            candidates: vec![Format::Adblock, Format::Hosts, Format::Plain],
        }
        .constrain(&[Format::Hosts, Format::Plain]);
        assert_eq!(partial.outcome, DetectOutcome::Ambiguous);
        assert_eq!(partial.candidates, vec![Format::Hosts, Format::Plain]);
    }
}
