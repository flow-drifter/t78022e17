//! `patterns.bin` (bundles.md §4): text and wildcard rules as they are written, and regex rules with a
//! pre-built sparse DFA each.
//!
//! Layout, little-endian: a 16-byte header (magic `PKTPATS\0`, format `u32`, entry count `u32`),
//! then per entry, in bundle order: its length `u32`, then kind `u8` (1 sparse DFA, 2 lazy DFA,
//! 3 matches every text, 4 a text rule), target `u8` (0 the text form, 1 `http://` + it), flags `u16`, rich set
//! `u32` (`u32::MAX` none), cost `u32` (the pattern's admission cost, below; 0 for kind 3), the
//! source (`u32` length + bytes), the shortcut (`u8` present, `u32` length + bytes), the regex
//! (`u32` length + bytes; lazy entries only) and the DFA (`u32` length + bytes; sparse entries
//! only, `regex-automata`'s little-endian serialisation with `u32` state ids).
//!
//! The DFA runs on the name's AdGuard text form, or `http://` + it (rules.md §3), unanchored,
//! asking only whether it matches. A rule's urlfilter shortcut is part of AdGuard's semantics:
//! the rule matches only when its shortcut occurs in `http://` + text, whatever its regex says. The
//! reader rebuilds an Aho-Corasick automaton over the shortcuts' first bytes
//! ([`picket_rules::wildcard::indexed`]), so only rules whose shortcut occurs (plus rules without one)
//! run. Every regex is built with picket-rules' syntax
//! ([`picket_rules::analysis::syntax_config`]) and NFA limit
//! ([`picket_rules::analysis::NFA_SIZE_LIMIT`]), as on core.
//!
//! **Text rules** ([`TextPattern`]) are matched from their source, without an automaton. The reader
//! takes their target, shortcut and cost from the source too and refuses an entry that says
//! otherwise.
//!
//! Haystacks are always printable ASCII (the text form escapes every other byte), so a DFA's
//! Unicode word-boundary heuristic never quits.
//!
//! **Admission: one cost model** (README §2 "Bounded"; bundles.md §2 "Determinism", §6;
//! rules.md §3; review round 1, B3). A pattern's cost is the reference matcher's
//! ([`picket_rules::matcher::pattern_cost`]: a text rule's record and strings, a regex's heap plus a
//! fresh cache), and admission is
//! the reference's rule ([`picket_rules::matcher::pattern_admission`]): exceptions first, then the
//! other patterns, each in bundle order (#153 §6.7: a new block pattern can't push an exception
//! out), patterns are kept while their costs fit [`picket_rules::matcher::pattern_admission_limit`]
//! of the budget; at the first that doesn't, it and every later one are dropped (patterns matching
//! every text, and those without a regex, cost nothing). The compiler takes the reference's
//! decisions as they are ([`PatternInput::admit`]), so it drops exactly what the reference drops
//! (listing them in [`BuiltPatterns::fates`] for core's `bundle_guardrail`), and writes each kept
//! entry's cost, in bundle order. The reader admits by the written costs in that order; the
//! written entries' costs fit the limit together, so under the same budget it keeps every entry,
//! and the edge never holds a different set than core's reference.
//!
//! **Edge memory.** A text rule counts with its cost. Each regex gets the smaller automaton the cost allows: a sparse DFA when its
//! bytes fit [`DFA_CAP`] and either the cost or the lazy alternative, otherwise a lazy (hybrid)
//! DFA whose fixed cache is the cost less its NFA (at most [`LAZY_CACHE`], at least the lazy DFA's
//! minimum). The reference's cost holds two NFAs and fresh caches, so an automaton is usually well
//! under it; the exceptions are near-literal regexes the reference runs as a bare prefilter
//! (`/[!]/` costs 0 there), which need about a kilobyte here. So the writer adds up the automata
//! with the reader's own measure ([`BuiltPatterns::edge_memory`]) and refuses to write a segment
//! whose automata pass the budget (core then keeps the previous version and raises an alert,
//! rather than publish a set the edge would cut), and the reader refuses, never cuts, a segment
//! whose automata pass the budget (a crafted file understating its costs). Either way the edge
//! runs exactly the reference's set or keeps its current head. [`PatternSegment::memory_usage`]
//! reports everything held: automata, records, strings and the Aho-Corasick automaton.
//!
//! **Lazy DFAs** keep their cache behind a `Mutex` shared by the query threads. Only regexes whose
//! DFA passes the per-rule cap or their cost run lazily (rare in real lists), each search holds the
//! lock for one scan of a name of at most ~1 KB, and splitting a cache per thread would multiply
//! its memory past the pattern's cost; so the lock stays (documented trade-off).

use std::io::Read;
use std::sync::Mutex;

use aho_corasick::AhoCorasick;
use picket_rules::Flags;
use picket_rules::adguard::{MatchTarget, is_regex_pattern, match_target};
use picket_rules::analysis::{NFA_SIZE_LIMIT, compiling, syntax_config};
use picket_rules::matcher::pattern_admission_limit;
use picket_rules::rule::{PatternForm, PatternSpec};
use picket_rules::wildcard::{TextPattern, indexed, shortcut_index};
use regex_automata::dfa::{Automaton, StartKind, dense, sparse};
use regex_automata::nfa::thompson;
use regex_automata::{Input, hybrid};

const FORMAT: u32 = 3;
use crate::alloc::{Allowance, AllowanceError};
use crate::bytes::ByteReader;
use crate::reader::{Growing, to_u64};

/// The file magic.
pub const MAGIC: [u8; 8] = *b"PKTPATS\0";
/// Per-rule cap on a sparse DFA's size; larger ones ship as a lazy DFA.
pub const DFA_CAP: usize = 256 * 1024;
/// Determinisation memory for one DFA build.
const DETERMINIZE_CAP: usize = 4 * DFA_CAP;
/// The largest fixed cache a lazy DFA gets.
pub const LAZY_CACHE: usize = 256 * 1024;
/// The default budget for a segment's automata: the reference matcher's regex budget
/// ([`picket_rules::matcher::REGEX_CACHE_BUDGET`]), so both admit the same patterns.
pub const DEFAULT_BUDGET: usize = picket_rules::matcher::REGEX_CACHE_BUDGET;
/// Upper bound for a published bundle, independent of activation memory checks.
pub const MAX_BUDGET: usize = 1024 << 20;
/// Most entries in one file: 64 Ki, six times the count at which core warns (10k patterns). Those
/// without a shortcut run on every query, and the compiler keeps far fewer of them
/// ([`picket_rules::admission`]). Their costs bound the RAM. The
/// writer refuses to write more (core then raises an alert for the bundle) rather than drop some
/// the reference would run. Policy bound (owner to confirm).
pub const MAX_ENTRIES: usize = 64 * 1024;
/// No rich set.
pub const NO_RICH: u32 = u32::MAX;

/// Distinct shortcuts a lookup remembers having run (a 1 KiB stack array).
const SEEN_CAP: usize = 256;

const KIND_DFA: u8 = 1;
const KIND_LAZY: u8 = 2;
const KIND_ALL: u8 = 3;
const KIND_TEXT: u8 = 4;

/// Why `patterns.bin` is refused, or can't be written.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PatternsError {
    #[error("not a patterns file")]
    Magic,
    #[error("patterns format {0} is not supported")]
    Format(u32),
    #[error("patterns entry {0} is malformed: {1}")]
    Entry(usize, &'static str),
    #[error("patterns file is over its limits")]
    Limits,
    #[error("patterns entry {0}: DFA refused: {1}")]
    Dfa(usize, String),
    /// The file couldn't be read (not a fault in its contents).
    #[error("reading patterns: {0}")]
    Read(String),
    #[error(transparent)]
    Allowance(#[from] AllowanceError),
}

/// What the writer did with one input pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatternFate {
    /// Written as text, without an automaton.
    Text,
    /// Written as a sparse DFA.
    Dfa,
    /// Written as a regex for a lazy DFA (its DFA is over [`DFA_CAP`] or its cost).
    Lazy,
    /// Matches every text holding its shortcut (no automaton).
    All,
    /// Matches nothing (`matches_nothing`, or a regex Go refuses): left out.
    Nothing,
    /// Too large to build even as a lazy DFA: dropped (rules.md §3; core raises `bundle_guardrail`).
    TooLarge,
    /// Past the memory budget: dropped (core raises `bundle_guardrail`).
    OverBudget,
    /// Past a limit on what a lookup runs: dropped (core raises `bundle_guardrail`).
    PastLimit,
}

/// The reference matcher's admission decision for one pattern
/// ([`picket_rules::matcher::pattern_admission`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatternAdmit {
    /// Resident, at this cost ([`picket_rules::matcher::pattern_cost`]).
    Resident { cost: usize },
    /// Past the budget: dropped.
    OverBudget,
    /// Its regex doesn't build: dropped.
    TooLarge,
    /// Past a limit on what a lookup runs ([`picket_rules::admission`]): dropped.
    PastLimit,
    /// Not decided by an admission (patterns matching every text, regex-less ones, and callers
    /// without a budget): the writer costs a regex itself and admits it by the reference's rule,
    /// like every written entry ([`build`]).
    Free,
}

/// One input to [`build`]: a pattern, the rich set its rule's conditions are in, and its
/// admission.
#[derive(Clone, Debug)]
pub struct PatternInput {
    pub spec: PatternSpec,
    /// The `rich.json` set (when the spec has `HAS_RICH`).
    pub rich_set: Option<u32>,
    pub admit: PatternAdmit,
}

enum Built {
    Text,
    Dfa(Vec<u8>),
    Lazy(String),
    All,
}

fn nfa_config() -> thompson::Config {
    thompson::Config::new()
        .nfa_size_limit(Some(NFA_SIZE_LIMIT))
        .which_captures(thompson::WhichCaptures::None)
}

/// What a resident pattern is written as, and the bytes it counts with on the edge.
fn build_one(form: &PatternForm, cost: usize) -> Result<(Built, usize), PatternFate> {
    match form {
        PatternForm::Text(_) => Ok((Built::Text, cost)),
        PatternForm::Regex(regex) => build_automaton(regex, cost),
        PatternForm::All => Ok((Built::All, 0)),
        PatternForm::Nothing => Err(PatternFate::Nothing),
    }
}

/// The automaton for a resident regex (see the module docs) and the bytes it holds.
fn build_automaton(regex: &str, cost: usize) -> Result<(Built, usize), PatternFate> {
    let mut builder = dense::Builder::new();
    builder.syntax(syntax_config()).thompson(nfa_config()).configure(
        dense::Config::new()
            .start_kind(StartKind::Unanchored)
            .unicode_word_boundary(true)
            .minimize(false)
            .dfa_size_limit(Some(DFA_CAP))
            .determinize_size_limit(Some(DETERMINIZE_CAP)),
    );
    let dfa = compiling(&[regex], move || builder.build(regex).ok())
        .and_then(|d| d.to_sparse().ok())
        .map(|s| s.to_bytes_little_endian())
        .filter(|b| b.len() <= DFA_CAP);
    if let Some(b) = &dfa
        && b.len() <= cost
    {
        let n = b.len();
        return Ok((Built::Dfa(dfa.unwrap_or_default()), n));
    }
    match (build_lazy(regex, cost), dfa) {
        (Ok((_, lazy)), Some(b)) if b.len() <= lazy => {
            let n = b.len();
            Ok((Built::Dfa(b), n))
        }
        (Ok((_, lazy)), _) => Ok((Built::Lazy(regex.to_string()), lazy)),
        (Err(_), Some(b)) => {
            let n = b.len();
            Ok((Built::Dfa(b), n))
        }
        (Err(_), None) => Err(PatternFate::TooLarge),
    }
}

/// A lazy DFA for `regex` whose fixed cache is `cost` less its NFA (at most [`LAZY_CACHE`], at
/// least the lazy DFA's minimum), and the bytes it can hold: the NFA plus that cache.
fn build_lazy(regex: &str, cost: usize) -> Result<(hybrid::dfa::DFA, usize), String> {
    let compile = || {
        thompson::Compiler::new()
            .syntax(syntax_config())
            .configure(nfa_config())
            .build(regex)
            .map_err(|e| e.to_string())
    };
    let nfa = compiling(&[regex], compile)?;
    let heap = nfa.memory_usage();
    let capacity = cost.saturating_sub(heap).min(LAZY_CACHE);
    let cfg = hybrid::dfa::Config::new()
        .unicode_word_boundary(true)
        .cache_capacity(capacity)
        .skip_cache_capacity_check(true);
    let min = cfg.get_minimum_cache_capacity(&nfa).map_err(|e| e.to_string())?;
    let dfa = hybrid::dfa::Builder::new()
        .configure(cfg)
        .build_from_nfa(nfa)
        .map_err(|e| e.to_string())?;
    Ok((dfa, heap.saturating_add(capacity.max(min))))
}

/// What [`build`] produced.
#[derive(Clone, Debug)]
pub struct BuiltPatterns {
    pub bytes: Vec<u8>,
    /// Index-aligned with the inputs.
    pub fates: Vec<PatternFate>,
    /// The bytes the written automata take on the edge (the reader's measure), for core's
    /// `bundle_budget_mib` count.
    pub edge_memory: usize,
}

/// Writes `patterns.bin` from patterns in bundle order, keeping what their admission keeps (see
/// the module docs). Every written cost goes through the reference's admission rule, as the
/// reader applies it: once an entry's cost doesn't fit [`pattern_admission_limit`] of `budget`,
/// it and every later regex entry are [`PatternFate::OverBudget`] and left out (never the case for
/// the compiler's [`PatternAdmit::Resident`] costs, which the reference admitted under the same
/// budget; a [`PatternAdmit::Free`] regex from a direct caller can hit it), so the reader keeps
/// every entry written (review round 2, nit). Refused past [`MAX_ENTRIES`] written entries, or
/// when the automata would take more than `budget` on the edge (the reader would refuse the
/// segment).
pub fn build(inputs: &[PatternInput], budget: usize) -> Result<BuiltPatterns, PatternsError> {
    let mut fates = Vec::with_capacity(inputs.len());
    let mut entries: Vec<Vec<u8>> = Vec::new();
    let mut edge_memory = 0usize;
    let limit = pattern_admission_limit(budget);
    let mut used = 0usize;
    let mut full = false;
    for p in inputs {
        // The reference's rule ([`picket_rules::matcher::pattern_admission`]) over written costs.
        let admit = |cost: usize, used: &mut usize, full: &mut bool| {
            if used.saturating_add(cost) > limit {
                *full = true;
                return Err(PatternFate::OverBudget);
            }
            let built = build_one(&p.spec.form, cost)?;
            *used = used.saturating_add(cost);
            Ok((built, cost))
        };
        let decided: Result<((Built, usize), usize), PatternFate> = match (p.admit, &p.spec.form) {
            (PatternAdmit::PastLimit, _) => Err(PatternFate::PastLimit),
            (_, PatternForm::All) => Ok(((Built::All, 0), 0)),
            (PatternAdmit::OverBudget, _) => Err(PatternFate::OverBudget),
            (PatternAdmit::TooLarge, _) => Err(PatternFate::TooLarge),
            (_, PatternForm::Nothing) => Err(PatternFate::Nothing),
            _ if full => Err(PatternFate::OverBudget),
            (PatternAdmit::Resident { cost }, _) => admit(cost, &mut used, &mut full),
            (PatternAdmit::Free, _) => match picket_rules::matcher::pattern_cost(&p.spec) {
                Some(cost) => admit(cost, &mut used, &mut full),
                None => Err(PatternFate::TooLarge),
            },
        };
        let ((built, real), cost) = match decided {
            Ok(x) => x,
            Err(f) => {
                fates.push(f);
                continue;
            }
        };
        edge_memory = edge_memory.saturating_add(real);
        let cost = u32::try_from(cost).map_err(|_| PatternsError::Limits)?;
        let (kind, regex, dfa, fate) = match built {
            Built::Dfa(b) => (KIND_DFA, String::new(), b, PatternFate::Dfa),
            Built::Lazy(regex) => (KIND_LAZY, regex, Vec::new(), PatternFate::Lazy),
            Built::Text => (KIND_TEXT, String::new(), Vec::new(), PatternFate::Text),
            Built::All => (KIND_ALL, String::new(), Vec::new(), PatternFate::All),
        };
        let mut e = Vec::new();
        e.push(kind);
        e.push(match p.spec.target {
            MatchTarget::Host => 0,
            MatchTarget::HttpHost => 1,
        });
        let flags = if p.spec.flags.contains(Flags::HAS_RICH) && p.rich_set.is_none() {
            p.spec.flags.without(Flags::HAS_RICH)
        } else {
            p.spec.flags
        };
        e.extend_from_slice(&flags.bits().to_le_bytes());
        let rich = if flags.contains(Flags::HAS_RICH) {
            p.rich_set.unwrap_or(NO_RICH)
        } else {
            NO_RICH
        };
        e.extend_from_slice(&rich.to_le_bytes());
        e.extend_from_slice(&cost.to_le_bytes());
        let src = p.spec.source.as_bytes();
        e.extend_from_slice(&length(src)?);
        e.extend_from_slice(src);
        match &p.spec.shortcut {
            Some(s) => {
                e.push(1);
                e.extend_from_slice(&length(s.as_bytes())?);
                e.extend_from_slice(s.as_bytes());
            }
            None => {
                e.push(0);
                e.extend_from_slice(&length(&[])?);
            }
        }
        e.extend_from_slice(&length(regex.as_bytes())?);
        e.extend_from_slice(regex.as_bytes());
        e.extend_from_slice(&length(&dfa)?);
        e.extend_from_slice(&dfa);
        entries.push(e);
        fates.push(fate);
    }
    if entries.len() > MAX_ENTRIES || edge_memory > budget {
        return Err(PatternsError::Limits);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&FORMAT.to_le_bytes());
    out.extend_from_slice(&u32::try_from(entries.len()).unwrap_or(0).to_le_bytes());
    for e in &entries {
        out.extend_from_slice(&length(e)?);
        out.extend_from_slice(e);
    }
    Ok(BuiltPatterns {
        bytes: out,
        fates,
        edge_memory,
    })
}

/// The length field of `bytes`.
fn length(bytes: &[u8]) -> Result<[u8; 4], PatternsError> {
    let n = u32::try_from(bytes.len()).map_err(|_| PatternsError::Limits)?;
    Ok(n.to_le_bytes())
}

struct LazyDfa {
    dfa: hybrid::dfa::DFA,
    cache: Mutex<hybrid::dfa::Cache>,
}

enum Automaton_ {
    Text(TextPattern),
    Dfa(Box<sparse::DFA<Vec<u8>>>),
    Lazy(Box<LazyDfa>),
    All,
}

/// One loaded pattern.
pub struct Pattern {
    automaton: Automaton_,
    target: MatchTarget,
    flags: Flags,
    rich: Option<u32>,
    /// The admission cost written for it.
    cost: usize,
    /// The bytes its automaton can hold (a DFA's own, a lazy DFA's NFA plus its full cache, a text
    /// rule's text).
    automaton_bytes: usize,
    source: String,
    shortcut: Option<String>,
}

impl std::fmt::Debug for Pattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pattern")
            .field("source", &self.source)
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

impl Pattern {
    /// The AdGuard pattern (`||ads*.example^`, `/regex/`).
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Plain `_EXACT` level bits, or `HAS_RICH` with [`Pattern::rich_set`].
    pub fn flags(&self) -> Flags {
        self.flags
    }

    /// The rich set, with `HAS_RICH`.
    pub fn rich_set(&self) -> Option<u32> {
        self.rich
    }

    /// True when it runs as a lazy DFA.
    pub fn is_lazy(&self) -> bool {
        matches!(self.automaton, Automaton_::Lazy(_))
    }

    /// What the shortcut index holds of its shortcut.
    fn indexed(&self) -> Option<&[u8]> {
        self.shortcut.as_deref().map(indexed)
    }

    /// Runs the automaton (the shortcut must already be known to occur).
    fn run(&self, text: &[u8], url: &[u8]) -> bool {
        let hay = match self.target {
            MatchTarget::Host => text,
            MatchTarget::HttpHost => url,
        };
        let input = Input::new(hay).earliest(true);
        match &self.automaton {
            Automaton_::Text(t) => t.is_match(hay),
            Automaton_::All => true,
            Automaton_::Dfa(d) => matches!(d.try_search_fwd(&input), Ok(Some(_))),
            Automaton_::Lazy(l) => match l.cache.lock() {
                Ok(mut c) => matches!(l.dfa.try_search_fwd(&mut c, &input), Ok(Some(_))),
                // A poisoned lock: search with a fresh cache rather than miss.
                Err(_) => {
                    let mut c = l.dfa.create_cache();
                    matches!(l.dfa.try_search_fwd(&mut c, &input), Ok(Some(_)))
                }
            },
        }
    }

    /// Bytes held: the record, its strings and its automaton.
    fn memory_usage(&self) -> usize {
        std::mem::size_of::<Pattern>().saturating_add(self.heap_usage())
    }

    /// Bytes held outside the record: its strings and its automaton.
    fn heap_usage(&self) -> usize {
        self.automaton_bytes
            .saturating_add(self.source.capacity())
            .saturating_add(self.shortcut.as_ref().map_or(0, String::capacity))
    }
}

/// A loaded `patterns.bin`.
pub struct PatternSegment {
    patterns: Vec<Pattern>,
    ac: Option<AhoCorasick>,
    /// Aho-Corasick pattern id → the patterns whose shortcut starts so.
    ac_targets: Vec<Vec<u32>>,
    /// Patterns without a shortcut: they run on every query.
    unshortcut: Vec<u32>,
    over_budget: usize,
    memory: usize,
}

impl std::fmt::Debug for PatternSegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PatternSegment")
            .field("patterns", &self.patterns.len())
            .field("over_budget", &self.over_budget)
            .finish_non_exhaustive()
    }
}

impl PatternSegment {
    /// A segment with no patterns.
    pub fn empty() -> PatternSegment {
        PatternSegment {
            patterns: Vec::new(),
            ac: None,
            ac_targets: Vec::new(),
            unshortcut: Vec::new(),
            over_budget: 0,
            memory: 0,
        }
    }

    /// Parses a `patterns.bin` held in memory: [`Entries::read`], then [`Entries::index`].
    pub fn from_bytes(data: &[u8], budget: usize) -> Result<PatternSegment, PatternsError> {
        let a = Allowance::unlimited();
        Ok(Entries::read(&mut ByteReader::new(data), budget, &mut Growing::new(&a))?.index())
    }
}

/// Where [`Entries::read`] takes a file's bytes from.
pub(crate) trait Source {
    /// Bytes not taken yet.
    fn left(&self) -> usize;
    /// The next `n` bytes, or `None` when fewer are left.
    fn take(&mut self, n: usize) -> Result<Option<&[u8]>, PatternsError>;
}

impl Source for ByteReader<'_> {
    fn left(&self) -> usize {
        self.remaining()
    }

    fn take(&mut self, n: usize) -> Result<Option<&[u8]>, PatternsError> {
        Ok(self.bytes(n).ok())
    }
}

/// A file read as its bytes are taken, and hashed on the way. It holds only the bytes last taken,
/// in a buffer charged to the allowance before it grows (never past the file's size).
pub(crate) struct Stream<'a, R> {
    input: R,
    left: usize,
    hash: blake3::Hasher,
    buffer: Vec<u8>,
    held: Growing<'a>,
}

impl<'a, R: Read> Stream<'a, R> {
    /// The `len` bytes of `input`.
    pub(crate) fn new(input: R, len: usize, allowance: &'a Allowance) -> Self {
        Stream {
            input,
            left: len,
            hash: blake3::Hasher::new(),
            buffer: Vec::new(),
            held: Growing::new(allowance),
        }
    }

    /// Reads what is left and returns the BLAKE3 id of the whole file.
    pub(crate) fn finish(mut self) -> Result<String, PatternsError> {
        let mut chunk = [0u8; 4096];
        while self.left > 0 {
            let n = self.left.min(chunk.len());
            let part = chunk.get_mut(..n).unwrap_or_default();
            self.input.read_exact(part).map_err(read_error)?;
            self.hash.update(part);
            self.left = self.left.saturating_sub(n);
        }
        Ok(self.hash.finalize().to_hex().to_string())
    }
}

impl<R: Read> Source for Stream<'_, R> {
    fn left(&self) -> usize {
        self.left
    }

    fn take(&mut self, n: usize) -> Result<Option<&[u8]>, PatternsError> {
        let Some(left) = self.left.checked_sub(n) else {
            return Ok(None);
        };
        self.held.grow_to(to_u64(n), "a patterns.bin entry")?;
        self.buffer.clear();
        self.buffer.reserve_exact(n);
        self.buffer.resize(n, 0);
        self.input.read_exact(&mut self.buffer).map_err(read_error)?;
        self.hash.update(&self.buffer);
        self.left = left;
        Ok(Some(&self.buffer))
    }
}

#[expect(clippy::needless_pass_by_value, reason = "a map_err argument")]
fn read_error(e: std::io::Error) -> PatternsError {
    PatternsError::Read(e.to_string())
}

/// The checked entries of a `patterns.bin`, before the shortcut index is built over them.
pub(crate) struct Entries {
    patterns: Vec<Pattern>,
    over_budget: usize,
    budget: usize,
}

impl Entries {
    /// Parses a `patterns.bin` one entry at a time, validating every DFA
    /// (`sparse::DFA::from_bytes`, the safe, validating constructor) and admitting entries by
    /// their written costs within `budget` (see the module docs). `held` is charged for each
    /// pattern as it is built.
    pub(crate) fn read(
        file: &mut impl Source,
        budget: usize,
        held: &mut Growing<'_>,
    ) -> Result<Entries, PatternsError> {
        let mut r = ByteReader::new(file.take(16)?.ok_or(PatternsError::Magic)?);
        let magic: [u8; 8] = r.array().map_err(|_| PatternsError::Magic)?;
        if magic != MAGIC {
            return Err(PatternsError::Magic);
        }
        let format = r.u32().map_err(|_| PatternsError::Magic)?;
        if format != FORMAT {
            return Err(PatternsError::Format(format));
        }
        let count =
            usize::try_from(r.u32().map_err(|_| PatternsError::Magic)?).map_err(|_| PatternsError::Limits)?;
        // Each entry takes at least its length field and fixed fields.
        if count > MAX_ENTRIES || count > file.left() / 20 {
            return Err(PatternsError::Limits);
        }
        let limit = pattern_admission_limit(budget);
        let mut memory = count.saturating_mul(std::mem::size_of::<Pattern>());
        held.grow_to(to_u64(memory), "patterns.bin")?;
        let mut patterns = Vec::with_capacity(count);
        let mut used = 0usize;
        let mut real = 0usize;
        let mut over_budget = 0usize;
        for i in 0..count {
            let short = || PatternsError::Entry(i, "length");
            let len = file.take(4)?.ok_or_else(short)?;
            let len = ByteReader::new(len).u32().map_err(|_| short())?;
            let len = usize::try_from(len).map_err(|_| short())?;
            let body = file.take(len)?.ok_or_else(short)?;
            if over_budget > 0 {
                over_budget = over_budget.saturating_add(1);
                continue;
            }
            // The cost is in the fixed fields, before anything is built.
            let cost = entry_cost(i, body)?;
            if used.saturating_add(cost) > limit {
                over_budget = over_budget.saturating_add(1);
                continue;
            }
            let p = parse_entry(i, body)?;
            used = used.saturating_add(p.cost);
            real = real.saturating_add(match p.automaton {
                Automaton_::Text(_) => p.cost,
                _ => p.automaton_bytes,
            });
            if real > budget {
                // Automata past the whole budget: costs that understate them (a crafted file).
                return Err(PatternsError::Limits);
            }
            memory = memory.saturating_add(p.heap_usage());
            held.grow_to(to_u64(memory), "patterns.bin")?;
            patterns.push(p);
        }
        if file.left() != 0 {
            return Err(PatternsError::Entry(count, "trailing bytes"));
        }
        Ok(Entries {
            patterns,
            over_budget,
            budget,
        })
    }

    /// Patterns left out for want of memory.
    pub(crate) fn over_budget(&self) -> usize {
        self.over_budget
    }

    /// Builds the shortcut index over the entries.
    pub(crate) fn index(self) -> PatternSegment {
        let Entries {
            patterns,
            over_budget,
            budget,
        } = self;
        let mut shortcuts: Vec<&[u8]> = patterns.iter().filter_map(Pattern::indexed).collect();
        shortcuts.sort_unstable();
        shortcuts.dedup();
        let mut ac_targets: Vec<Vec<u32>> = vec![Vec::new(); shortcuts.len()];
        let mut unshortcut = Vec::new();
        for (pi, p) in patterns.iter().enumerate() {
            let pi = u32::try_from(pi).unwrap_or(u32::MAX);
            match p.indexed() {
                Some(s) => {
                    if let Ok(k) = shortcuts.binary_search(&s)
                        && let Some(t) = ac_targets.get_mut(k)
                    {
                        t.push(pi);
                    }
                }
                None => unshortcut.push(pi),
            }
        }
        let held = patterns
            .iter()
            .map(Pattern::memory_usage)
            .sum::<usize>()
            .saturating_add(
                patterns
                    .capacity()
                    .saturating_sub(patterns.len())
                    .saturating_mul(std::mem::size_of::<Pattern>()),
            );
        let lists = |targets: &Vec<Vec<u32>>, unshortcut: &Vec<u32>| {
            let ids = targets.iter().map(Vec::capacity).sum::<usize>();
            let ids = ids.saturating_add(unshortcut.capacity());
            targets
                .capacity()
                .saturating_mul(std::mem::size_of::<Vec<u32>>())
                .saturating_add(ids.saturating_mul(4))
        };
        let room = budget
            .saturating_sub(held)
            .saturating_sub(lists(&ac_targets, &unshortcut));
        let ac = (!shortcuts.is_empty())
            .then(|| shortcut_index(&shortcuts, room))
            .flatten();
        if ac.is_none() && !shortcuts.is_empty() {
            // Without the automaton every pattern is checked directly (their shortcuts too).
            unshortcut = (0..patterns.len())
                .filter_map(|i| u32::try_from(i).ok())
                .collect();
            ac_targets.clear();
        }
        let memory = held
            .saturating_add(ac.as_ref().map_or(0, AhoCorasick::memory_usage))
            .saturating_add(lists(&ac_targets, &unshortcut));
        PatternSegment {
            patterns,
            ac,
            ac_targets,
            unshortcut,
            over_budget,
            memory,
        }
    }
}

impl PatternSegment {
    /// Patterns left out for want of memory (they match nothing; the edge counts them).
    pub fn over_budget(&self) -> usize {
        self.over_budget
    }

    /// Patterns held.
    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    /// True with no patterns.
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Pattern `i`.
    pub fn get(&self, i: u32) -> Option<&Pattern> {
        usize::try_from(i).ok().and_then(|i| self.patterns.get(i))
    }

    /// Bytes held (see the module docs).
    pub fn memory_usage(&self) -> usize {
        self.memory
    }

    /// The admission costs written for the patterns held, added up.
    pub fn cost(&self) -> usize {
        self.patterns.iter().fold(0usize, |n, p| n.saturating_add(p.cost))
    }

    /// The largest rich set a pattern names (checked against the part's `rich.json`).
    pub fn max_rich_idx(&self) -> Option<u32> {
        self.patterns.iter().filter_map(|p| p.rich).max()
    }

    /// Calls `hit` with each pattern matching `text` (the AdGuard text form) given `url`
    /// (`http://` + text), in pattern order within each group, each pattern at most once.
    pub fn for_each_match(&self, text: &[u8], url: &[u8], mut hit: impl FnMut(u32, &Pattern)) {
        if self.patterns.is_empty() {
            return;
        }
        // Shortcuts already run, on the stack, so that a lookup allocates nothing. Past `SEEN_CAP`
        // distinct ones in a name, what precedes an occurrence says whether it is the first.
        let mut seen = [0u32; SEEN_CAP];
        let mut n_seen = 0usize;
        if let Some(ac) = &self.ac {
            for m in ac.find_overlapping_iter(url) {
                let id = u32::try_from(m.pattern().as_usize()).unwrap_or(u32::MAX);
                if seen.get(..n_seen).unwrap_or(&[]).contains(&id) {
                    continue;
                }
                if let Some(slot) = seen.get_mut(n_seen) {
                    *slot = id;
                    n_seen = n_seen.saturating_add(1);
                } else if let (Some(found), Some(before)) =
                    (url.get(m.range()), url.get(..m.end().saturating_sub(1)))
                    && contains(before, found)
                {
                    continue;
                }
                for &pi in self
                    .ac_targets
                    .get(m.pattern().as_usize())
                    .map_or(&[][..], Vec::as_slice)
                {
                    if let Some(p) = self.get(pi)
                        && p.shortcut
                            .as_deref()
                            .is_none_or(|s| indexed(s).len() == s.len() || contains(url, s.as_bytes()))
                        && p.run(text, url)
                    {
                        hit(pi, p);
                    }
                }
            }
        }
        for &pi in &self.unshortcut {
            let Some(p) = self.get(pi) else { continue };
            // Without an automaton (build failure) shortcuts are checked here.
            if let Some(sc) = p.shortcut.as_deref()
                && !contains(url, sc.as_bytes())
            {
                continue;
            }
            if p.run(text, url) {
                hit(pi, p);
            }
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

/// An entry's admission cost (0 for an entry matching every text), from its fixed fields.
fn entry_cost(i: usize, body: &[u8]) -> Result<usize, PatternsError> {
    let e = |m| PatternsError::Entry(i, m);
    let mut r = ByteReader::new(body);
    let kind = r.u8().map_err(|_| e("kind"))?;
    let _target = r.u8().map_err(|_| e("target"))?;
    let _flags = r.u16().map_err(|_| e("flags"))?;
    let _rich = r.u32().map_err(|_| e("rich"))?;
    let cost = r.u32().map_err(|_| e("cost"))?;
    Ok(if kind == KIND_ALL {
        0
    } else {
        usize::try_from(cost).map_err(|_| e("cost"))?
    })
}

fn parse_entry(i: usize, body: &[u8]) -> Result<Pattern, PatternsError> {
    let e = |m| PatternsError::Entry(i, m);
    let mut r = ByteReader::new(body);
    let kind = r.u8().map_err(|_| e("kind"))?;
    let target = match r.u8().map_err(|_| e("target"))? {
        0 => MatchTarget::Host,
        1 => MatchTarget::HttpHost,
        _ => return Err(e("target")),
    };
    let flags = Flags(r.u16().map_err(|_| e("flags"))?);
    let rich = r.u32().map_err(|_| e("rich"))?;
    let cost = usize::try_from(r.u32().map_err(|_| e("cost"))?).map_err(|_| e("cost"))?;
    let has_rich = flags.contains(Flags::HAS_RICH);
    if flags.without(Flags::HAS_RICH).without(Flags::ALL_EXACT) != Flags::NONE
        || (has_rich && (rich == NO_RICH || flags != Flags::HAS_RICH))
        || (!has_rich && (rich != NO_RICH || flags.is_empty()))
    {
        return Err(e("flags"));
    }
    let slen = usize::try_from(r.u32().map_err(|_| e("source"))?).map_err(|_| e("source"))?;
    let source = std::str::from_utf8(r.bytes(slen).map_err(|_| e("source"))?)
        .map_err(|_| e("source"))?
        .to_string();
    let has_sc = r.u8().map_err(|_| e("shortcut"))?;
    let sclen = usize::try_from(r.u32().map_err(|_| e("shortcut"))?).map_err(|_| e("shortcut"))?;
    let sc = r.bytes(sclen).map_err(|_| e("shortcut"))?;
    let shortcut = match has_sc {
        0 if sclen == 0 => None,
        1 => Some(std::str::from_utf8(sc).map_err(|_| e("shortcut"))?.to_string()),
        _ => return Err(e("shortcut")),
    };
    let rlen = usize::try_from(r.u32().map_err(|_| e("regex"))?).map_err(|_| e("regex"))?;
    let regex = std::str::from_utf8(r.bytes(rlen).map_err(|_| e("regex"))?).map_err(|_| e("regex"))?;
    let dlen = usize::try_from(r.u32().map_err(|_| e("dfa"))?).map_err(|_| e("dfa"))?;
    let dfa_bytes = r.bytes(dlen).map_err(|_| e("dfa"))?;
    if r.remaining() != 0 {
        return Err(e("trailing bytes"));
    }
    // Only a regex rule needs an automaton.
    if matches!(kind, KIND_DFA | KIND_LAZY) && (!is_regex_pattern(&source) || PatternForm::is_all(&source)) {
        return Err(e("source"));
    }
    let (automaton, automaton_bytes, cost) = match kind {
        KIND_DFA => {
            if !regex.is_empty() || dlen > DFA_CAP {
                return Err(e("dfa"));
            }
            let (d, n) =
                sparse::DFA::from_bytes(dfa_bytes).map_err(|x| PatternsError::Dfa(i, x.to_string()))?;
            if n != dfa_bytes.len() {
                return Err(e("dfa length"));
            }
            if d.start_kind() == StartKind::Anchored {
                return Err(e("dfa start"));
            }
            // Measured as the writer measures it: its serialised size (what the owned copy holds).
            (Automaton_::Dfa(Box::new(d.to_owned())), dlen, cost)
        }
        KIND_LAZY => {
            if !dfa_bytes.is_empty() {
                return Err(e("lazy"));
            }
            let (dfa, bytes) = build_lazy(regex, cost).map_err(|x| PatternsError::Dfa(i, x))?;
            let cache = Mutex::new(dfa.create_cache());
            (Automaton_::Lazy(Box::new(LazyDfa { dfa, cache })), bytes, cost)
        }
        KIND_TEXT => {
            let text = TextPattern::new(&source).ok_or(e("text"))?;
            if !regex.is_empty()
                || !dfa_bytes.is_empty()
                || target != match_target(&source)
                || shortcut != picket_rules::adguard::shortcut(&source)
                || text.cost(&source, shortcut.as_deref()) != Some(cost)
            {
                return Err(e("text"));
            }
            let bytes = text.heap_usage();
            (Automaton_::Text(text), bytes, cost)
        }
        KIND_ALL => {
            if !regex.is_empty() || !dfa_bytes.is_empty() || !PatternForm::is_all(&source) {
                return Err(e("all"));
            }
            (Automaton_::All, 0, 0)
        }
        _ => return Err(e("kind")),
    };
    Ok(Pattern {
        automaton,
        target,
        flags,
        rich: has_rich.then_some(rich),
        cost,
        automaton_bytes,
        source,
        shortcut,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_rules::classify::{Item, Line, classify_adblock_line};

    fn spec(line: &str) -> PatternSpec {
        // A regex no ordinary name matches is a browser rule of an Adblock list.
        if picket_rules::adguard::is_regex_pattern(line) {
            let bits = Flags::B_EXACT.bits();
            let rule = picket_rules::Rule::from_stored("dns", "regex", line, bits, "{}");
            return rule.unwrap().pattern_spec().unwrap();
        }
        match classify_adblock_line(line, false) {
            Line::Items(v) => match v.into_iter().next() {
                Some(Item::Rule(r)) => r.pattern_spec().unwrap(),
                o => panic!("{o:?}"),
            },
            o => panic!("{o:?}"),
        }
    }

    fn input(line: &str) -> PatternInput {
        PatternInput {
            spec: spec(line),
            rich_set: None,
            admit: PatternAdmit::Free,
        }
    }

    fn cost(p: &PatternInput) -> usize {
        picket_rules::matcher::pattern_cost(&p.spec).unwrap()
    }

    /// The smallest budget whose admission limit holds `need`.
    fn budget_for(need: usize) -> usize {
        (need..need * 2)
            .find(|&b| pattern_admission_limit(b) >= need)
            .unwrap()
    }

    fn matches(seg: &PatternSegment, text: &str) -> Vec<u32> {
        let url = format!("http://{text}");
        let mut v = Vec::new();
        seg.for_each_match(text.as_bytes(), url.as_bytes(), |i, _| v.push(i));
        v.sort_unstable();
        v
    }

    #[test]
    fn dfa_lazy_all() {
        let inputs: Vec<PatternInput> = ["||ads*.example^", "/^track[0-9]+\\./", "/.*/", "/[!]/"]
            .iter()
            .map(|l| input(l))
            .collect();
        let built = build(&inputs, DEFAULT_BUDGET).unwrap();
        assert_eq!(
            built.fates,
            vec![
                PatternFate::Text,
                PatternFate::Dfa,
                PatternFate::All,
                PatternFate::Dfa
            ]
        );
        let seg = PatternSegment::from_bytes(&built.bytes, DEFAULT_BUDGET).unwrap();
        assert_eq!(matches(&seg, "ads1.example"), vec![0, 2]);
        assert_eq!(matches(&seg, "track12.net"), vec![1, 2]);
        assert_eq!(matches(&seg, "a!b.example"), vec![2, 3]);
        assert_eq!(seg.get(0).unwrap().source(), "||ads*.example^");
    }

    /// Regexes as high as Go allows, read from a list, built and loaded as an edge does, on half the
    /// stack that a Rust thread has.
    #[test]
    fn the_highest_regexes_fit_half_the_stack_of_a_thread() {
        // Too many states for a DFA, so the edge compiles the regex itself.
        let inner = "[ab][^x]{20}c";
        let nested = |open: &str, close: &str, n| format!("{}{inner}{}", open.repeat(n), close.repeat(n));
        let optional = |n| format!("{}a{}{inner}", "(?:$b".repeat(n), "|$c)?".repeat(n));
        let shared = |n| format!("{0}a|{0}b{inner}", ".".repeat(n));
        for (regex, higher) in [
            (nested("(?:a|b", ")", 499), nested("(?:a|b", ")", 500)),
            (nested("(?:a|", ")+", 498), nested("(?:a|", ")+", 499)),
            (nested("(?:a|b", ")*", 332), nested("(?:a|b", ")*", 333)),
            (shared(996), shared(997)),
            // The deepest found: the compiler takes the shared `$` out as a level of its own.
            (optional(332), optional(333)),
        ] {
            let read = move || {
                let line = format!("/{regex}/");
                classify_adblock_line(&line, false);
                let built = build(&[input(&line)], DEFAULT_BUDGET).unwrap();
                assert_eq!(built.fates, [PatternFate::Lazy], "{line}");
                let seg = PatternSegment::from_bytes(&built.bytes, DEFAULT_BUDGET).unwrap();
                matches(&seg, "ads.example");
                assert_eq!(spec(&format!("/{higher}/")).form, PatternForm::Nothing);
            };
            let thread = std::thread::Builder::new().stack_size(1 << 20).spawn(read);
            thread.unwrap().join().unwrap();
        }
    }

    #[test]
    fn big_regex_goes_lazy_and_budget_cuts_in_order() {
        // A DFA far past its cost and the per-rule cap: lazy, with a cache sized from the cost.
        let big = input("/(?:a|b)*a(?:a|b){12}/");
        let built = build(std::slice::from_ref(&big), DEFAULT_BUDGET).unwrap();
        assert_eq!(built.fates[0], PatternFate::Lazy);
        let seg = PatternSegment::from_bytes(&built.bytes, DEFAULT_BUDGET).unwrap();
        assert!(seg.get(0).unwrap().is_lazy());
        assert_eq!(matches(&seg, "abbbbbbbbbbbb.example"), vec![0]);
        assert!(matches(&seg, "bbbbbbbbbbbbb.example").is_empty());
        let p = seg.get(0).unwrap();
        assert!(p.automaton_bytes <= p.cost, "{} > {}", p.automaton_bytes, p.cost);
        assert_eq!(
            built.edge_memory, p.automaton_bytes,
            "the writer measures as the reader"
        );
        // The reader cuts by the written costs, in order, as the reference would at that budget.
        let small = input("||ads*.example^");
        let all = vec![small.clone(), big.clone(), small.clone()];
        let built = build(&all, DEFAULT_BUDGET).unwrap();
        let seg = PatternSegment::from_bytes(&built.bytes, 1).unwrap();
        assert_eq!(seg.over_budget(), 3);
        assert!(seg.is_empty());
        let first = budget_for(cost(&small));
        let seg = PatternSegment::from_bytes(&built.bytes, first).unwrap();
        assert_eq!(
            (seg.len(), seg.over_budget()),
            (1, 2),
            "everything after the first miss"
        );
        // Admission decisions from the inputs: dropped ones aren't written.
        let mut dropped = all.clone();
        dropped[1].admit = PatternAdmit::OverBudget;
        dropped[2].admit = PatternAdmit::OverBudget;
        let built = build(&dropped, DEFAULT_BUDGET).unwrap();
        assert_eq!(
            built.fates,
            vec![
                PatternFate::Text,
                PatternFate::OverBudget,
                PatternFate::OverBudget
            ]
        );
        assert_eq!(
            PatternSegment::from_bytes(&built.bytes, DEFAULT_BUDGET)
                .unwrap()
                .len(),
            1
        );
    }

    /// A source is kept whole at any length, also over the longest a list's rule has.
    #[test]
    fn a_long_source_is_kept_whole() {
        for len in [65_535, 65_536, 65_537] {
            let line = format!("/^[{}]\\./", "a".repeat(len - 7));
            assert_eq!(line.len(), len);
            let built = build(&[input(&line)], DEFAULT_BUDGET).unwrap();
            let seg = PatternSegment::from_bytes(&built.bytes, DEFAULT_BUDGET).unwrap();
            let p = seg.get(0).unwrap();
            assert_eq!(p.source(), line);
            assert_eq!(matches(&seg, "a.example"), [0]);
        }
    }

    /// A text rule is matched from its source, so what an entry says beside it has to follow from it.
    #[test]
    fn a_text_entry_that_contradicts_its_source_is_refused() {
        let good = build(&[input("||ads*.example^")], DEFAULT_BUDGET).unwrap();
        assert_eq!(good.edge_memory, cost(&input("||ads*.example^")));
        let seg = PatternSegment::from_bytes(&good.bytes, DEFAULT_BUDGET).unwrap();
        assert_eq!(seg.cost(), good.edge_memory);
        // After the header and the entry's length: kind, target, flags, rich, cost, source.
        let body = 20;
        let source = body + 14;
        for (at, byte) in [
            (body, KIND_DFA),
            (body + 1, 0),
            (body + 8, good.bytes[body + 8] ^ 1),
            // Another source: a regex, everything, another shortcut.
            (source, b'x'),
            (source + 9, b'x'),
        ] {
            let mut bad = good.bytes.clone();
            assert_ne!(bad[at], byte, "byte {at}");
            bad[at] = byte;
            assert!(
                PatternSegment::from_bytes(&bad, DEFAULT_BUDGET).is_err(),
                "byte {at}"
            );
        }
        for len in 0..good.bytes.len() {
            assert!(PatternSegment::from_bytes(&good.bytes[..len], DEFAULT_BUDGET).is_err());
        }
        // Longer than any text a name has.
        let long = input(&format!("||{}*.example^", "a".repeat(1_100)));
        assert_eq!(
            build(&[long], DEFAULT_BUDGET).unwrap().fates,
            [PatternFate::TooLarge]
        );
    }

    /// Review round 1, B3 (b): the writer and reader share one cost, so a segment written within a
    /// budget is read whole with that budget, DFA and lazy entries alike (the reader once counted
    /// a DFA's in-memory size plus the source and shortcut bytes, and dropped the tail).
    #[test]
    fn written_within_a_budget_reads_whole_with_it() {
        for lines in [
            vec!["/(?:ab|ab|ab|ab|ab|ab|ab|ab|ab|ab)+c/"],
            vec![
                "/(?:a|b)*a(?:a|b){12}/",
                "/(?:a|b)*b(?:a|b){12}/",
                "/(?:a|c)*a(?:a|c){12}/",
            ],
            vec!["/^ad0[a-z]+\\./", "/(?:a|b)*a(?:a|b){12}/", "/^ad1[a-z]+\\./"],
        ] {
            let mut inputs: Vec<PatternInput> = lines.iter().map(|l| input(l)).collect();
            let total: usize = inputs.iter().map(cost).sum();
            let budget = budget_for(total);
            for p in inputs.iter_mut() {
                p.admit = PatternAdmit::Resident { cost: cost(p) };
            }
            let built = build(&inputs, DEFAULT_BUDGET).unwrap();
            let seg = PatternSegment::from_bytes(&built.bytes, budget).unwrap();
            assert_eq!((seg.len(), seg.over_budget()), (lines.len(), 0), "{lines:?}");
        }
    }

    /// The reader trusts no cost: a segment whose automata take more than the whole budget is
    /// refused (not cut), whatever costs it claims; the writer refuses to write one.
    #[test]
    fn crafted_costs_are_refused() {
        let dfas: Vec<PatternInput> = (0..8)
            .map(|i| input(&format!("/^track{i}[0-9]+\\.example\\.(?:com|net|org)/")))
            .collect();
        let built = build(&dfas, DEFAULT_BUDGET).unwrap();
        assert!(built.edge_memory > 0);
        // A budget below the automata, with costs that fit its admission limit (a caller's
        // understated costs; real ones would be over the budget, the reference's rule): the writer
        // won't write the segment ...
        let understated: Vec<PatternInput> = dfas
            .iter()
            .cloned()
            .map(|mut p| {
                p.admit = PatternAdmit::Resident { cost: 1 };
                p
            })
            .collect();
        let u = build(&understated, DEFAULT_BUDGET).unwrap();
        assert_eq!(
            build(&understated, u.edge_memory - 1).unwrap_err(),
            PatternsError::Limits
        );
        // ... and a reader given costs of 1 for it refuses it rather than admit by cost.
        let mut b = built.bytes.clone();
        let mut off = 16;
        for _ in 0..8 {
            let len = u32::from_le_bytes(b[off..off + 4].try_into().unwrap()) as usize;
            b[off + 4 + 8..off + 4 + 12].copy_from_slice(&1u32.to_le_bytes());
            off += 4 + len;
        }
        assert_eq!(
            PatternSegment::from_bytes(&b, built.edge_memory - 1).unwrap_err(),
            PatternsError::Limits
        );
        assert_eq!(
            PatternSegment::from_bytes(&b, built.edge_memory).unwrap().len(),
            8
        );
        // A lazy entry's cache comes from its cost, so understating the cost shrinks it (to the
        // lazy DFA's minimum); the real sizes still bound the segment.
        let lazy = input("/(?:a|b)*a(?:a|b){12}/");
        let many: Vec<PatternInput> = (0..8).map(|_| lazy.clone()).collect();
        let built = build(&many, DEFAULT_BUDGET).unwrap();
        let mut b = built.bytes.clone();
        let mut off = 16;
        for _ in 0..8 {
            let len = u32::from_le_bytes(b[off..off + 4].try_into().unwrap()) as usize;
            b[off + 4 + 8..off + 4 + 12].copy_from_slice(&1u32.to_le_bytes());
            off += 4 + len;
        }
        let shrunk = PatternSegment::from_bytes(&b, DEFAULT_BUDGET).unwrap();
        let real: usize = (0..8).map(|i| shrunk.get(i).unwrap().automaton_bytes).sum();
        assert!(real < built.edge_memory, "{real} vs {}", built.edge_memory);
        assert_eq!(
            PatternSegment::from_bytes(&b, real - 1).unwrap_err(),
            PatternsError::Limits
        );
        assert_eq!(
            matches(&shrunk, "abbbbbbbbbbbb.example").len(),
            8,
            "a small cache still matches"
        );
    }

    #[test]
    fn suricata_and_misp_regexes_match_what_their_regex_matches() {
        // urlfilter's shortcut, which `adblock` rules keep, would need `bmalware`, `example`,
        // `x2eevil` or `dtrack` here and miss every hit: these go without one. `top` is in every
        // match of its regex, so it stays.
        use picket_rules::formats::{DomainsAs, Format, parse_line};
        let rule = |item: Option<Item>| match item {
            Some(Item::Rule(r)) => r,
            o => panic!("{o:?}"),
        };
        let mut specs: Vec<PatternSpec> = [
            r"/\bmalware\b/",
            r"/evil\.example$|bad\.test$/",
            r"/\x2eevil\.example$/",
            r"/^[a-z]{8}\.top$/",
        ]
        .iter()
        .map(|pcre| {
            let text = format!("alert dns $HOME_NET any -> any any (dns.query; pcre:\"{pcre}\"; sid:1;)");
            match parse_line(Format::Suricata, DomainsAs::Exact, &text, false) {
                Line::Items(v) => rule(v.into_iter().next()).pattern_spec().unwrap(),
                o => panic!("{o:?}"),
            }
        })
        .collect();
        for v in [r"\bmalware\b", r"ads\dtrack"] {
            let item = picket_rules::misp::map_item_with("regex", v, false);
            specs.push(rule(Some(item)).pattern_spec().unwrap());
        }
        assert_eq!(
            specs.iter().map(|s| s.shortcut.as_deref()).collect::<Vec<_>>(),
            [None, None, None, Some("top"), None, None]
        );
        let inputs: Vec<PatternInput> = specs
            .into_iter()
            .map(|spec| PatternInput {
                spec,
                rich_set: None,
                admit: PatternAdmit::Free,
            })
            .collect();
        let built = build(&inputs, DEFAULT_BUDGET).unwrap();
        let seg = PatternSegment::from_bytes(&built.bytes, DEFAULT_BUDGET).unwrap();
        assert_eq!(matches(&seg, "malware.example"), vec![0, 4]);
        assert_eq!(matches(&seg, "bad.test"), vec![1]);
        assert_eq!(matches(&seg, "a.evil.example"), vec![1, 2]);
        assert_eq!(matches(&seg, "abcdefgh.top"), vec![3]);
        assert_eq!(matches(&seg, "ads1track.example"), vec![5]);
        assert!(matches(&seg, "antimalware.example").is_empty());
    }

    /// The index stays small when shortcuts end with one another, and what it holds only the start of is
    /// checked whole.
    #[test]
    fn long_shortcuts() {
        let run = "ab".repeat(100);
        let mut lines: Vec<String> = (0..run.len() - 40)
            .map(|i| format!("||x*{}^", &run[i..]))
            .collect();
        lines.push(format!(r"/{}\.x/", "b".repeat(40)));
        lines.push(format!("*{}c*", "d".repeat(40)));
        let inputs: Vec<PatternInput> = lines.iter().map(|l| input(l)).collect();
        let built = build(&inputs, DEFAULT_BUDGET).unwrap();
        let seg = PatternSegment::from_bytes(&built.bytes, DEFAULT_BUDGET).unwrap();
        assert!(
            seg.memory_usage() < 2 * built.edge_memory,
            "{} {}",
            seg.memory_usage(),
            built.edge_memory
        );
        let last = u32::try_from(lines.len()).unwrap() - 1;
        let name = |label: &str| matches(&seg, label);
        assert_eq!(name(&format!("{}.x", "b".repeat(40))), vec![last - 1]);
        assert!(name(&format!("{}.x", "b".repeat(39))).is_empty());
        assert_eq!(name(&format!("{}c", "d".repeat(40))), vec![last]);
        assert!(name(&format!("{}c", "d".repeat(39))).is_empty());
        assert_eq!(
            name(&format!("x.{}", &run[run.len() - 42..])),
            vec![last - 3, last - 2]
        );
    }

    /// What a full budget's worth of rules takes stays within it: with few long shortcuts, whose index is
    /// a table, with many that share their start, and with bytes of other scripts.
    #[test]
    fn a_full_budget_holds_the_index() {
        const BUDGET: usize = 1 << 20;
        let run = "abcdefghijklmnopqrstuvwxyz0123456789.".repeat(6);
        let rules = |n: usize, starts: usize| -> Vec<String> {
            (0..n)
                .map(|i| format!("*{:02}{run}{i:03}*", i % starts))
                .collect()
        };
        let mixed: Vec<String> = (0..40u32)
            .map(|i| {
                format!(
                    "*{}*",
                    char::from_u32(0x400 + i * 37).unwrap().to_string().repeat(8)
                )
            })
            .chain(rules(700, 9))
            .collect();
        // Regexes that take more here than they are charged.
        let regexes = (0..880)
            .map(|i| {
                format!("{i:04}")
                    .chars()
                    .map(|c| format!("[{c}]"))
                    .collect::<String>()
            })
            .map(|r| format!("/{r}/"));
        let literal: Vec<String> = regexes.chain(rules(30, 30)).collect();
        for lines in [literal, rules(700, 16), rules(700, 30), rules(700, 100), mixed] {
            let inputs: Vec<PatternInput> = lines
                .iter()
                .map(|l| {
                    let rule = picket_rules::Rule::from_stored(
                        "dns",
                        if l.starts_with('/') { "regex" } else { "pattern" },
                        l,
                        Flags::B_EXACT.bits(),
                        "{}",
                    );
                    PatternInput {
                        spec: rule.unwrap().pattern_spec().unwrap(),
                        rich_set: None,
                        admit: PatternAdmit::Free,
                    }
                })
                .collect();
            let built = build(&inputs, BUDGET).unwrap();
            let seg = PatternSegment::from_bytes(&built.bytes, BUDGET).unwrap();
            assert!(
                seg.memory_usage() <= BUDGET,
                "{} {}",
                seg.memory_usage(),
                seg.cost()
            );
        }
    }

    /// A name with more shortcuts than a lookup remembers still runs each pattern once.
    #[test]
    fn many_shortcuts_in_one_name() {
        let digits = |n: usize| format!("{n:03}");
        let lines: Vec<String> = (0..400).map(|n| format!("*{}*", digits(n))).collect();
        let inputs: Vec<PatternInput> = lines.iter().map(|l| input(l)).collect();
        let built = build(&inputs, DEFAULT_BUDGET).unwrap();
        let seg = PatternSegment::from_bytes(&built.bytes, DEFAULT_BUDGET).unwrap();
        let mut name: String = (0..400).map(digits).collect();
        name.push_str("399398");
        let hits = matches(&seg, &name);
        assert_eq!(hits, (0..400).collect::<Vec<u32>>());
    }

    #[test]
    fn shortcut_is_enforced() {
        // A pattern matches only when its shortcut occurs, whatever its regex says.
        let s = spec(r"/\bads\b/$dnstype=A");
        assert_eq!(s.shortcut.as_deref(), Some("bads"));
        let built = build(
            &[PatternInput {
                spec: s.clone(),
                rich_set: Some(0),
                admit: PatternAdmit::Free,
            }],
            DEFAULT_BUDGET,
        )
        .unwrap();
        let seg = PatternSegment::from_bytes(&built.bytes, DEFAULT_BUDGET).unwrap();
        assert_eq!(seg.get(0).unwrap().rich_set(), Some(0));
        assert_eq!(matches(&seg, "ads.bads.example"), vec![0]);
        assert!(matches(&seg, "ads.example").is_empty(), "no shortcut, no match");
    }

    /// Review round 2, nit: `Free` regex entries (direct callers; the compiler never writes one)
    /// are admitted by the reference's rule too: once one doesn't fit the admission limit, it and
    /// every later regex entry are dropped as over the budget (patterns matching every text stay),
    /// so the reader keeps every entry the writer wrote.
    #[test]
    fn free_entries_follow_the_admission_rule() {
        let regexes: Vec<PatternInput> = (0..6).map(|i| input(&format!("/^ad{i}[a-z]+x\\./"))).collect();
        let need: usize = regexes.iter().take(3).map(cost).sum();
        let budget = budget_for(need);
        let all = input("/.*/");
        let mut inputs = regexes.clone();
        inputs.insert(4, all);
        let built = build(&inputs, budget).unwrap();
        use PatternFate::*;
        let written = |f: &PatternFate| matches!(f, Dfa | Lazy | All);
        assert!(built.fates[..3].iter().all(written), "{:?}", built.fates);
        assert_eq!(built.fates[3], OverBudget, "{:?}", built.fates);
        assert_eq!(built.fates[4], All, "matches every text: kept");
        assert!(
            built.fates[5..].iter().all(|f| *f == OverBudget),
            "{:?}",
            built.fates
        );
        let seg = PatternSegment::from_bytes(&built.bytes, budget).unwrap();
        assert_eq!(seg.over_budget(), 0, "the reader keeps every written entry");
        assert_eq!(seg.len(), built.fates.iter().filter(|f| written(f)).count());
    }

    #[test]
    fn refusals() {
        let built = build(&[input("||ads*.example^")], DEFAULT_BUDGET).unwrap();
        for cut in [0, 5, 16, 20, built.bytes.len() - 1] {
            assert!(PatternSegment::from_bytes(&built.bytes[..cut], DEFAULT_BUDGET).is_err());
        }
        let mut bad = built.bytes.clone();
        let n = bad.len();
        bad[n - 30] ^= 0xff;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fuzz/robustness test checks no-panic behavior; parse outcome is irrelevant"
        )]
        let _ = PatternSegment::from_bytes(&bad, DEFAULT_BUDGET);
        // An automaton, or a match of every text, for a rule that says something else.
        for (line, written, other) in [
            ("/^ad[0-9]+x/", "/^ad[0-9]+x/", "||ad[0-9]+x^"),
            ("/.*/", "/.*/", "|.*|"),
            ("/a./", "/a./\0", "/.*/"),
        ] {
            let mut bytes = build(&[input(line)], DEFAULT_BUDGET).unwrap().bytes;
            let at = bytes
                .windows(written.len())
                .position(|w| w == written.as_bytes())
                .unwrap();
            bytes[at..at + other.len()].copy_from_slice(other.as_bytes());
            assert!(
                PatternSegment::from_bytes(&bytes, DEFAULT_BUDGET).is_err(),
                "{other}"
            );
        }
        // The writer refuses more entries than the reader takes.
        let all = input("/.*/");
        let many = vec![all; MAX_ENTRIES + 1];
        assert_eq!(build(&many, DEFAULT_BUDGET).unwrap_err(), PatternsError::Limits);
    }
}
