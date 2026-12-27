//! Matching of AdGuard's text and wildcard rules (`-ads.`, `||ads*.example^`), and of regex rules that are only
//! a text (`/^ads\.example$/`), from their text, without a regex or an automaton.
//!
//! [`TextPattern`] decides exactly as urlfilter's regex for the same rule does
//! ([`crate::adguard::pattern_to_go_regex`]):
//!
//! - `*` is any run of bytes, and `^` one separator byte or the end of the text;
//! - `|` at the start and at the end anchors the rule there, and is an ordinary byte elsewhere;
//! - `||` starts the rule at the host of `http://` + text, or after a dot of it that only
//!   `a-z 0-9 - _ .` precede.
//!
//! Other regex rules, and the `*` of bare globs and of exceptions, which follow other rules, are not
//! matched here.
//!
//! **Time.** Between two stars the text is fixed, so where such a piece starts decides where it ends,
//! and a later start never ends earlier. The first place a piece fits is therefore the best one, and
//! no place is tried again: a search takes at most the text's length times the rule's.

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};

use crate::adguard::{URL_PREFIX, is_regex_pattern, matches_all};

/// The longest text a rule can need: `http://` and a name of 253 bytes, each written `\DDD`. A rule that
/// needs more matches nothing and is dropped, as a regex too large to build.
const MAX_NEEDED: usize = 7 + 4 * 253;
/// The longest text of a DNS pattern or regex, with a regex's slashes and without the rule's options.
/// A longer one is skipped where a list is read ([`crate::classify::WarnReason::PatternTooLong`]): what a
/// few such lines cost grows faster than their length. The longest in 114 public lists has 81 bytes.
pub const MAX_PATTERN_LEN: usize = 4096;
/// What a rule is charged beyond its strings: its record, and its places in the lists of the index.
const RECORD_COST: usize = 256;
/// What a byte of its shortcut is charged, for the index over them (up to a state each, while it is
/// built too).
const SHORTCUT_BYTE_COST: usize = 32;

/// The bytes of a shortcut that the index over a bundle's shortcuts holds. Every state of it lists each
/// shortcut its text ends with, so without a limit its size would grow with their lengths squared.
const INDEXED: usize = 32;

/// Where a rule's text has to start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Start {
    Anywhere,
    /// `|`: at the start of the text.
    Text,
    /// `||`: at the host, or at a label of it.
    Label,
}

/// A text or wildcard rule, ready to match.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TextPattern {
    /// The rule without its anchors, lowercased.
    text: Box<[u8]>,
    /// The fewest bytes it can match.
    min_len: u32,
    start: Start,
    /// `|` at the end: the match ends with the text.
    end: bool,
}

impl TextPattern {
    /// Reads a normalised pattern ([`crate::adguard::normalize_pattern`]). `None` for one that matches every
    /// text ([`crate::adguard::matches_all`]), and for a regex rule that is more than a text.
    pub fn new(pattern: &str) -> Option<TextPattern> {
        if is_regex_pattern(pattern) {
            return TextPattern::of_regex(pattern);
        }
        if matches_all(pattern) {
            return None;
        }
        let (start, rest) = if let Some(rest) = pattern.strip_prefix("||") {
            (Start::Label, rest)
        } else if let Some(rest) = pattern.strip_prefix('|') {
            (Start::Text, rest)
        } else {
            (Start::Anywhere, pattern)
        };
        let (end, rest) = match rest.strip_suffix('|') {
            Some(rest) => (true, rest),
            None => (false, rest),
        };
        // The two other runes that fold to ASCII under `(?i)`.
        let text = rest
            .to_ascii_lowercase()
            .replace('\u{17f}', "s")
            .replace('\u{212a}', "k")
            .into_bytes();
        Some(TextPattern::with(pattern, text, start, end))
    }

    /// Reads a regex rule that is only a text: letters, digits, `-`, `_`, `\.` and `\-`, with `^` before it, `$`
    /// after it, both or neither. A list can have many thousand (`/ads\.example$/`), and an automaton for
    /// each is charged some 17 KiB.
    fn of_regex(pattern: &str) -> Option<TextPattern> {
        let regex = pattern.strip_prefix('/')?.strip_suffix('/')?;
        let (start, rest) = match regex.strip_prefix('^') {
            Some(rest) => (Start::Text, rest),
            None => (Start::Anywhere, regex),
        };
        let (end, rest) = match rest.strip_suffix('$') {
            Some(rest) => (true, rest),
            None => (false, rest),
        };
        let mut text = Vec::with_capacity(rest.len());
        let mut bytes = rest.bytes();
        while let Some(b) = bytes.next() {
            text.push(match b {
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' => b.to_ascii_lowercase(),
                b'\\' => bytes.next().filter(|b| matches!(b, b'.' | b'-'))?,
                _ => return None,
            });
        }
        (!text.is_empty()).then(|| TextPattern::with(pattern, text, start, end))
    }

    /// `text`: the rule `pattern` without its anchors, lowercased.
    fn with(pattern: &str, text: Vec<u8>, start: Start, end: bool) -> TextPattern {
        // Only the separators at the end can stand for the end of the text.
        let open = text.iter().rev().take_while(|b| matches!(b, b'^' | b'*')).count();
        let needed = text.iter().take(text.len().saturating_sub(open));
        let min_len = needed.filter(|&&b| b != b'*').count();
        let too_long = pattern.len() > MAX_PATTERN_LEN || min_len > MAX_NEEDED;
        let min_len = u32::try_from(min_len).ok().filter(|_| !too_long);
        TextPattern {
            text: text.into_boxed_slice(),
            min_len: min_len.unwrap_or(u32::MAX),
            start,
            end,
        }
    }

    /// True when the rule matches `text`: a name's or address's text form, or `http://` + it, as
    /// [`crate::adguard::match_target`] says for the rule. The text is lowercase already.
    pub fn is_match(&self, text: &[u8]) -> bool {
        if u32::try_from(text.len()).is_ok_and(|n| self.min_len > n) {
            return false;
        }
        if self.start == Start::Anywhere {
            return self.after_star(&self.text, text, 0);
        }
        let (first, rest) = split_star(&self.text);
        let done = |end: usize| match rest {
            Some(rest) => self.after_star(rest, text, end),
            None => !self.end || end == text.len(),
        };
        if self.start == Start::Text {
            return fits(first, text, 0).is_some_and(done);
        }
        let Some(host) = text.strip_prefix(URL_PREFIX.as_bytes()) else {
            return false;
        };
        let mut at = URL_PREFIX.len();
        let mut bytes = host.iter().enumerate();
        loop {
            if let Some(end) = fits(first, text, at) {
                // With a star after it, the first label it fits leaves the most text for the rest.
                if done(end) || rest.is_some() {
                    return done(end);
                }
            }
            // The next label: after a dot that something precedes.
            at = loop {
                match bytes.next() {
                    Some((i, b'.')) if i > 0 => {
                        break URL_PREFIX.len().saturating_add(i).saturating_add(1);
                    }
                    Some((_, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.')) => {}
                    _ => return false,
                }
            };
        }
    }

    /// Matches `pattern`, which follows a star, in `text` from `at` on.
    fn after_star(&self, mut pattern: &[u8], text: &[u8], mut at: usize) -> bool {
        loop {
            let (piece, rest) = split_star(pattern);
            let Some(rest) = rest else {
                return if self.end {
                    // It ends with the text, so it starts at most its own length before the end.
                    let from = at.max(text.len().saturating_sub(piece.len()));
                    (from..=text.len()).any(|i| fits(piece, text, i) == Some(text.len()))
                } else {
                    find(piece, text, at).is_some()
                };
            };
            match find(piece, text, at) {
                Some(end) => at = end,
                None => return false,
            }
            pattern = rest;
        }
    }

    /// What the rule, written `source` and with this shortcut, costs against a bundle's pattern budget,
    /// from its text alone. `None` for one too long to match anything.
    pub fn cost(&self, source: &str, shortcut: Option<&str>) -> Option<usize> {
        // The rule as written and as it is matched, and the shortcut.
        let text = source.len().saturating_mul(2);
        let text = text.saturating_add(shortcut.map_or(0, str::len));
        let index = shortcut.map_or(0, |s| indexed(s).len());
        let index = index.saturating_mul(SHORTCUT_BYTE_COST);
        (self.min_len != u32::MAX).then(|| RECORD_COST.saturating_add(text).saturating_add(index))
    }

    /// Bytes held outside the record.
    pub fn heap_usage(&self) -> usize {
        self.text.len()
    }
}

/// The part of a shortcut that [`shortcut_index`] is given. Where it occurs, the rest is still to check.
pub fn indexed(shortcut: &str) -> &[u8] {
    let bytes = shortcut.as_bytes();
    bytes.get(..INDEXED).unwrap_or(bytes)
}

/// The automaton that finds the shortcuts of a bundle's patterns ([`indexed`]) in one pass over a text;
/// `None` when it can't be built. For up to a hundred the library makes a table with an entry for each
/// state and byte: three times as fast, but larger than what the rules are charged, so it is kept only
/// when it fits in `room`.
pub fn shortcut_index(shortcuts: &[&[u8]], room: usize) -> Option<AhoCorasick> {
    let build = |kind| {
        AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .kind(kind)
            .build(shortcuts)
            .ok()
    };
    let chosen = build(None)?;
    if chosen.kind() == AhoCorasickKind::ContiguousNFA || chosen.memory_usage() <= room {
        return Some(chosen);
    }
    build(Some(AhoCorasickKind::ContiguousNFA))
}

/// The text before the first star, and what follows the star.
fn split_star(pattern: &[u8]) -> (&[u8], Option<&[u8]>) {
    let mut parts = pattern.splitn(2, |&b| b == b'*');
    (parts.next().unwrap_or(&[]), parts.next())
}

/// Where the first fit of `piece` in `text` from `at` on ends.
fn find(piece: &[u8], text: &[u8], at: usize) -> Option<usize> {
    (at..=text.len()).find_map(|i| fits(piece, text, i))
}

/// Where `piece`, which has no star, ends when it starts at `at`.
fn fits(piece: &[u8], text: &[u8], at: usize) -> Option<usize> {
    let text_len = text.len();
    let text = text.get(at..)?;
    for (i, &p) in piece.iter().enumerate() {
        let Some(&b) = text.get(i) else {
            // The text ended: only separators can still fit.
            let left = piece.get(i..).unwrap_or(&[]);
            return left.iter().all(|&p| p == b'^').then_some(text_len);
        };
        if if p == b'^' { !is_separator(b) } else { p != b } {
            return None;
        }
    }
    Some(at.saturating_add(piece.len()))
}

/// AdGuard's separator class ([`crate::adguard::REGEX_SEPARATOR`]).
fn is_separator(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'%' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(pattern: &str, text: &str) -> bool {
        TextPattern::new(pattern).unwrap().is_match(text.as_bytes())
    }

    #[test]
    fn anchors_stars_and_separators() {
        assert!(hit("||ads.", "http://x.ads.example"));
        assert!(!hit("||ads.", "http://xads.example"));
        assert!(
            !hit("||ads.", "http://a!b.ads.example"),
            "only ordinary bytes before the dot"
        );
        assert!(!hit("||x", "http://.x"), "something precedes the dot");
        assert!(hit("||a|", "http://a.b.a"), "a later label is tried");
        assert!(!hit("||a|", "http://a.b"));
        assert!(hit("||a*b^", "http://x.a.c.b"));
        assert!(hit("|ads*net|", "ads.net.example.net"));
        assert!(!hit("|ads*net|", "ads.net.example"));
        assert!(hit("a^^|", "x.a"), "separators stand for the end");
        assert!(!hit("a^b", "a.b"));
        assert!(hit("a^b", "a|b"));
        assert!(hit("a|b", "a|b"));
        assert!(hit("ADS\u{212a}", "adsk"));
        assert!(!hit("*a*a*a", "aa"));
        // Each separator but those at the end takes a byte.
        let long = |piece: &str| TextPattern::new(&format!("a{}", piece.repeat(1100))).unwrap();
        assert_eq!(long("^*").cost("", None), Some(RECORD_COST));
        assert_eq!(long("^b").cost("", None), None);
        assert_eq!(TextPattern::new("a^*b^*").unwrap().min_len, 3);
        assert!(TextPattern::new("/x+/").is_none());
        assert!(TextPattern::new("||").is_none());
    }
}
