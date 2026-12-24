//! The globs of a feed provider's `files` and `exclude` (feeds.md §1 "Provider feeds"): `*`
//! matches within one path segment, `**` (a whole segment) across any number of segments, and
//! every other character matches itself. An entry without a wildcard is an exact name
//! ([`literal`]): it selects one path, may be longer than a pattern, and [`Set`] looks it up
//! instead of matching it.
//!
//! **Literal paths** ([`escape`]): in a pattern holding `*`, `\*` stands for a literal `*` and
//! `\\` for a literal `\` (any other `\` is itself). Core adds a file's path to `files` (adding a
//! feed) or `exclude` (deleting one) in this form, so a path that holds `*` selects or excludes
//! only itself, never its siblings (`?` and `[` aren't wildcards here).
//!
//! Matching is bounded: at most [`MAX_PATTERN`] bytes per wildcard pattern, and the segment matcher
//! fills one row of states per pattern segment, so no pattern takes more than
//! `segments × pattern segments` steps.

use std::borrow::Cow;
use std::collections::HashMap;

/// The longest pattern with a wildcard, in bytes.
pub const MAX_PATTERN: usize = 512;

/// The longest exact name, in bytes: the longest file a feed may read.
pub const MAX_LITERAL: usize = 1024;

/// One element of a pattern segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tok {
    Byte(u8),
    Star,
}

/// One pattern segment: `**`, or bytes and stars.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Seg {
    Any,
    Toks(Vec<Tok>),
}

/// The segments of a pattern holding `*`, with `\*` and `\\` read as literals.
fn parse(pattern: &str) -> Vec<Seg> {
    let b = pattern.as_bytes();
    let mut segs = Vec::new();
    let mut cur: Vec<Tok> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' if matches!(b.get(i + 1), Some(b'*' | b'\\')) => {
                cur.push(Tok::Byte(b[i + 1]));
                i += 2;
                continue;
            }
            b'*' => cur.push(Tok::Star),
            b'/' => segs.push(std::mem::take(&mut cur)),
            c => cur.push(Tok::Byte(c)),
        }
        i += 1;
    }
    segs.push(cur);
    segs.into_iter()
        .map(|t| {
            if t == [Tok::Star, Tok::Star] {
                Seg::Any
            } else {
                Seg::Toks(t)
            }
        })
        .collect()
}

/// The one path an entry without a wildcard names, with `\*` and `\\` read as literals; `None`
/// for a pattern with a wildcard (an unescaped `*`).
pub fn literal(p: &str) -> Option<Cow<'_, str>> {
    if !p.contains('*') {
        return Some(Cow::Borrowed(p));
    }
    let mut out = String::with_capacity(p.len());
    let mut chars = p.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => return None,
            '\\' => out.push(chars.next_if(|n| matches!(n, '*' | '\\')).unwrap_or(c)),
            c => out.push(c),
        }
    }
    Some(Cow::Owned(out))
}

/// True when `p` holds a wildcard (an unescaped `*`): a pattern for a module that lists files.
pub fn is_glob(p: &str) -> bool {
    literal(p).is_none()
}

/// A literal path as a pattern that matches only it: in a path holding `*`, each `\` becomes
/// `\\` and each `*` becomes `\*`; any other path is already its own pattern.
pub fn escape(path: &str) -> String {
    if !path.contains('*') {
        return path.to_string();
    }
    let mut out = String::with_capacity(path.len() + 8);
    for c in path.chars() {
        if c == '\\' || c == '*' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Checks an entry's syntax: an exact name is at most [`MAX_LITERAL`] bytes (its escapes don't
/// count); a pattern is at most [`MAX_PATTERN`], and a `**` in it must be a whole segment.
pub fn check(p: &str) -> Result<(), String> {
    if p.chars().any(char::is_control) {
        return Err("a pattern can't hold control characters".into());
    }
    if let Some(path) = literal(p) {
        return if path.len() > MAX_LITERAL {
            Err(format!("a file name is at most {MAX_LITERAL} bytes"))
        } else {
            Ok(())
        };
    }
    if p.len() > MAX_PATTERN {
        return Err(format!("a pattern with * is at most {MAX_PATTERN} bytes"));
    }
    for seg in parse(p) {
        if let Seg::Toks(t) = seg
            && t.windows(2).any(|w| w == [Tok::Star, Tok::Star])
        {
            return Err(format!("{p:?}: ** must be a whole path segment"));
        }
    }
    Ok(())
}

/// True when `path` matches `pattern`.
pub fn matches(pattern: &str, path: &str) -> bool {
    if let Some(name) = literal(pattern) {
        return name == path;
    }
    if pattern.len() > MAX_PATTERN {
        return false;
    }
    let p = parse(pattern);
    let s: Vec<&str> = path.split('/').collect();
    // Bottom-up over the pattern's segments, one row per segment: `next[j]` says the pattern
    // segments after `i` match the path segments from `j`, `cur[j]` the same from `i`. Without
    // recursion, a deep path can't exhaust the stack.
    let mut next: Vec<bool> = (0..=s.len()).map(|j| j == s.len()).collect();
    let mut cur = vec![false; s.len() + 1];
    for seg in p.iter().rev() {
        for j in (0..=s.len()).rev() {
            cur[j] = if *seg == Seg::Any {
                // Zero or more whole segments: end the `**` here, or let it take one more.
                next[j] || (j < s.len() && cur[j + 1])
            } else {
                j < s.len() && next[j + 1] && seg_one(seg, s[j].as_bytes())
            };
        }
        std::mem::swap(&mut next, &mut cur);
    }
    next[0]
}

fn seg_one(p: &Seg, s: &[u8]) -> bool {
    match p {
        Seg::Any => true,
        Seg::Toks(t) => one(t, s),
    }
}

/// One segment against a pattern segment where `*` matches any run of bytes (iterative, with
/// the usual single-backtrack-point algorithm: linear in practice, quadratic at worst).
fn one(p: &[Tok], s: &[u8]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while si < s.len() {
        match p.get(pi) {
            Some(Tok::Byte(b)) if *b == s[si] => {
                pi += 1;
                si += 1;
            }
            Some(Tok::Star) => {
                star = Some(pi);
                pi += 1;
                mark = si;
            }
            _ => {
                if let Some(st) = star {
                    pi = st + 1;
                    mark += 1;
                    si = mark;
                } else {
                    return false;
                }
            }
        }
    }
    while p.get(pi) == Some(&Tok::Star) {
        pi += 1;
    }
    pi == p.len()
}

/// Entries to match many paths against: exact names are looked up, so only the patterns with a
/// wildcard are matched one by one.
pub struct Set<'a> {
    /// Each exact name's entries, as written (one path can be escaped in more than one way).
    names: HashMap<Cow<'a, str>, Vec<&'a str>>,
    patterns: Vec<&'a str>,
}

impl<'a> Set<'a> {
    pub fn new(entries: &'a [String]) -> Self {
        let mut names: HashMap<_, Vec<_>> = HashMap::new();
        let mut patterns = Vec::new();
        for entry in entries {
            match literal(entry) {
                Some(name) => names.entry(name).or_default().push(entry.as_str()),
                None => patterns.push(entry.as_str()),
            }
        }
        Self { names, patterns }
    }

    /// The entries that match `path`: its exact names, then the patterns.
    pub fn matching(&self, path: &str) -> impl Iterator<Item = &'a str> {
        self.names
            .get(path)
            .into_iter()
            .flatten()
            .copied()
            .chain(self.patterns.iter().copied().filter(move |p| matches(p, path)))
    }

    /// True when an entry matches `path`.
    pub fn contains(&self, path: &str) -> bool {
        self.matching(path).next().is_some()
    }
}

/// The directory prefix a pattern can reach: the leading segments without a wildcard (`""` for
/// a pattern that starts with one). A walk descends only into directories on such a prefix, or
/// below one whose rest may hold `**`.
pub fn literal_prefix(pattern: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let segs: Vec<&str> = pattern.split('/').collect();
    for (i, seg) in segs.iter().enumerate() {
        if i + 1 == segs.len() || seg.contains('*') {
            break;
        }
        out.push(*seg);
    }
    out
}

/// True when a directory `dir` (segments) may hold a file `pattern` matches: the pattern's
/// directory part can match `dir` itself or something below it.
pub fn may_reach(pattern: &str, dir: &[&str]) -> bool {
    let p: Vec<Seg> = if pattern.contains('*') {
        parse(pattern)
    } else {
        pattern
            .split('/')
            .map(|s| Seg::Toks(s.bytes().map(Tok::Byte).collect()))
            .collect()
    };
    // The pattern's directory segments: all but the last, unless the last is `**`, which
    // matches directories too.
    let dirs = match p.last() {
        Some(Seg::Any) => &p[..],
        _ => &p[..p.len().saturating_sub(1)],
    };
    reach(dirs, dir, 0, 0)
}

fn reach(p: &[Seg], d: &[&str], i: usize, j: usize) -> bool {
    if j == d.len() {
        // The whole directory matched a prefix of the pattern: files or deeper directories
        // below it may match.
        return true;
    }
    if i == p.len() {
        return false;
    }
    if p[i] == Seg::Any {
        // `**` absorbs any number of the directory's segments: anything below may match.
        return true;
    }
    seg_one(&p[i], d[j].as_bytes()) && reach(p, d, i + 1, j + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stars_stay_in_a_segment_and_double_stars_cross() {
        assert!(matches("adblock/*.txt", "adblock/tif.txt"));
        assert!(!matches("adblock/*.txt", "adblock/sub/tif.txt"));
        assert!(!matches("adblock/*.txt", "hosts/tif.txt"));
        assert!(matches(
            "adblock/*-onlydomains.txt",
            "adblock/pro-onlydomains.txt"
        ));
        assert!(matches("**/*.txt", "a.txt"));
        assert!(matches("**/*.txt", "a/b/c.txt"));
        assert!(matches("lists/**/list.json", "lists/x/list.json"));
        assert!(matches("lists/**/list.json", "lists/list.json"));
        assert!(!matches("lists/**/list.json", "other/x/list.json"));
        assert!(matches("a/b.txt", "a/b.txt"));
        assert!(!matches("a/b.txt", "a/bxtxt"));
        assert!(matches("*", "anything"));
        assert!(!matches("*", "a/b"));
        assert!(matches("a*b*c", "aXXbYYc"));
        assert!(!matches("a*b*c", "aXXbYY"));
    }

    #[test]
    fn checks_and_reach() {
        assert!(check("a/**/b").is_ok());
        assert!(check("a/x**/b").is_err());
        assert!(is_glob("a/*.txt") && !is_glob("a/b.txt"));
        assert_eq!(literal_prefix("adblock/*.txt"), vec!["adblock"]);
        assert_eq!(literal_prefix("lists/x/list.json"), vec!["lists", "x"]);
        assert!(literal_prefix("*.txt").is_empty());
        assert!(may_reach("adblock/*.txt", &["adblock"]));
        assert!(!may_reach("adblock/*.txt", &["hosts"]));
        assert!(!may_reach("adblock/*.txt", &["adblock", "sub"]));
        assert!(may_reach("lists/**/list.json", &["lists", "a", "b"]));
        assert!(may_reach("lists/*/list.json", &["lists", "a"]));
        assert!(!may_reach("lists/*/list.json", &["lists", "a", "b"]));
        assert!(may_reach("**/x.txt", &["any", "depth"]));
        assert!(may_reach("x.txt", &[]));
        assert!(!may_reach("x.txt", &["sub"]));
        // A trailing `**` matches files at any depth below, so the walk goes there.
        assert!(matches("lists/**", "lists/sub/x.txt"));
        assert!(may_reach("lists/**", &["lists", "sub"]));
        assert!(!may_reach("lists/**", &["hosts"]));
        assert!(may_reach("**", &["any", "depth"]));
    }

    /// feeds.md §1: a literal path added to `files` or `exclude` selects only itself, even when
    /// it holds `*` (`?` and `[` match themselves anyway).
    #[test]
    fn escaped_literal_paths_match_only_themselves() {
        for path in [
            "lists/a*b.txt",
            "x/*",
            "back\\slash*.txt",
            "q?x[1].txt",
            "plain/a.txt",
            "**",
        ] {
            let e = escape(path);
            assert!(matches(&e, path), "{e:?} vs {path:?}");
            assert!(!is_glob(&e), "{e:?} is no glob");
            assert!(check(&e).is_ok(), "{e:?}");
        }
        assert_eq!(
            escape("plain/a.txt"),
            "plain/a.txt",
            "a path without * is unchanged"
        );
        let e = escape("lists/a*b.txt");
        assert_eq!(e, "lists/a\\*b.txt");
        assert!(!matches(&e, "lists/aXb.txt"), "a sibling isn't selected");
        assert!(!matches(&escape("**"), "a/b"));
        assert!(!matches(&escape("x/*"), "x/y"));
        assert!(matches("q?x[1].txt", "q?x[1].txt") && !matches("q?x[1].txt", "qax1.txt"));
        // An escaped star beside a real one.
        assert!(matches("a\\**", "a*xyz") && !matches("a\\**", "axyz"));
        assert!(is_glob("a\\**"));
        // A directory a literal path names is reached, its siblings aren't.
        assert!(may_reach(&escape("d*r/x.txt"), &["d*r"]));
        assert!(!may_reach(&escape("d*r/x.txt"), &["dXr"]));
    }

    /// An exact name may be as long as a path, escaped or not; a pattern keeps its own limit.
    #[test]
    fn exact_names_are_longer_than_patterns() {
        for path in ["a".repeat(600), "*".repeat(MAX_LITERAL)] {
            let e = escape(&path);
            assert_eq!(check(&e), Ok(()));
            assert!(matches(&e, &path) && !matches(&e, "a"));
        }
        assert!(check(&"a".repeat(MAX_LITERAL + 1)).is_err());
        assert!(check(&escape(&"*".repeat(MAX_LITERAL + 1))).is_err());
        let glob = |n: usize| "a".repeat(n - 1) + "*";
        assert_eq!(check(&glob(MAX_PATTERN)), Ok(()));
        assert!(check(&glob(MAX_PATTERN + 1)).is_err());
        assert!(!matches(&glob(MAX_PATTERN + 1), &"a".repeat(600)));
    }

    /// A set answers as matching every entry one by one does.
    #[test]
    fn a_set_agrees_with_matching_each_entry() {
        let entries: Vec<String> = [
            "a/b.txt",
            r"a/x\*.txt",
            r"a\b\*",
            r"a\\b\*",
            "a/*.txt",
            "**/deep.txt",
            r"a\b",
        ]
        .map(String::from)
        .into();
        let set = Set::new(&entries);
        for path in [
            "a/b.txt",
            "a/x*.txt",
            "a/xy.txt",
            r"a\b*",
            r"a\b",
            "c/d/deep.txt",
            "none",
            "a/*.txt",
        ] {
            let mut one_by_one: Vec<&str> = entries
                .iter()
                .map(String::as_str)
                .filter(|e| matches(e, path))
                .collect();
            let mut looked_up: Vec<&str> = set.matching(path).collect();
            one_by_one.sort_unstable();
            looked_up.sort_unstable();
            assert_eq!(looked_up, one_by_one, "{path}");
            assert_eq!(set.contains(path), !one_by_one.is_empty(), "{path}");
        }
        assert_eq!(set.matching(r"a\b*").count(), 2, "two spellings of one name");
    }

    #[test]
    fn pathological_patterns_stay_fast() {
        let p = "*a*a*a*a*a*a*a*a*a*a*a*a*b";
        let s = "a".repeat(400);
        assert!(!matches(p, &s));
        let p = vec!["**"; 100].join("/") + "/x";
        let s = vec!["d"; 100].join("/");
        assert!(!matches(&p, &s));
    }

    /// Plain backtracking over the parsed segments (exponential, fine for tiny inputs): the
    /// reference the memoised walk must agree with.
    fn naive(p: &[Seg], s: &[&str]) -> bool {
        match p.split_first() {
            None => s.is_empty(),
            Some((Seg::Any, rest)) => (0..=s.len()).any(|k| naive(rest, &s[k..])),
            Some((seg, rest)) => s
                .split_first()
                .is_some_and(|(first, tail)| seg_one(seg, first.as_bytes()) && naive(rest, tail)),
        }
    }

    #[test]
    fn double_stars_agree_with_backtracking() {
        let pat_segs = ["**", "a", "*", "b*", "*a"];
        let path_segs = ["a", "b", "ab", "ba"];
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % u64::try_from(n).unwrap()).unwrap()
        };
        for _ in 0..5000 {
            let pat: Vec<&str> = (0..=next(5)).map(|_| pat_segs[next(pat_segs.len())]).collect();
            let path: Vec<&str> = (0..=next(6)).map(|_| path_segs[next(path_segs.len())]).collect();
            let (pat, path) = (pat.join("/"), path.join("/"));
            let s: Vec<&str> = path.split('/').collect();
            assert_eq!(matches(&pat, &path), naive(&parse(&pat), &s), "{pat} vs {path}");
        }
    }

    /// Many `**` against a deep path that doesn't match: each `**` state takes two moves, so
    /// this stays at segments × pattern segments instead of scanning every suffix per state.
    #[test]
    fn many_double_stars_against_a_deep_path_take_two_moves_per_state() {
        // 169 `**` and `x`: 509 bytes, within MAX_PATTERN, so the matcher runs.
        let p = vec!["**"; 169].join("/") + "/x";
        assert!(check(&p).is_ok());
        let s = vec!["d"; 3000].join("/");
        assert!(!matches(&p, &s));
        assert!(matches(&p, &(s + "/x")));
    }

    /// A path far deeper than any recursion could follow on a thread's stack.
    #[test]
    fn a_very_deep_path_is_matched_without_recursion() {
        let s = vec!["d"; 50_000].join("/") + "/x";
        assert!(matches("**/x", &s));
        assert!(matches("d/**/d/x", &s));
        assert!(!matches("**/y", &s));
    }
}
