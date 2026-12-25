//! Proofs about pattern regexes (rules.md §3 "Dropped only when it can't change a decision").
//!
//! They run on names and addresses, which are ASCII, so their automata are built without the runes that
//! only other texts hold. A proof that comes to a limit counts as "matches". The limits are sizes and
//! counted work, not times, so a build decides the same way every time (bundles.md §2 "Determinism").

use regex_automata::hybrid::{self, LazyStateID};
use regex_automata::nfa::thompson::State;
use regex_automata::util::look::Look;
use regex_automata::util::primitives::StateID;
use regex_automata::util::start;
use regex_automata::{Anchored, MatchKind, nfa::thompson, util::syntax};

use crate::adguard::{MatchTarget, URL_PREFIX, pattern_ascii_regex};
use crate::rule::{PatternForm, PatternSpec};

/// The NFA size limit for every pattern regex, the same on core and edge (bundles.md §4).
pub const NFA_SIZE_LIMIT: usize = 2 * 1024 * 1024;

/// Rust's nesting limit for pattern regexes: Go accepts parse trees up to 1000 high (`maxHeight`),
/// and the translation adds at most one group level per Go level (regex-syntax's default is 250).
pub const NEST_LIMIT: u32 = 2_100;

/// The regex syntax every pattern regex is built with, on core and edge alike (picket-bundle must
/// use it too, or a deep regex Go accepts would fail to build there).
pub fn syntax_config() -> syntax::Config {
    syntax::Config::new()
        .unicode(true)
        .utf8(true)
        .nest_limit(NEST_LIMIT)
}

/// The groups and repetitions a regex may have for its compiler to run on the caller's stack.
const FEW_LEVELS: usize = 100;
/// The stack of the thread that compiles any other regex. The deepest regex Go accepts needs under
/// 2 MiB (`docs/benchmarks/regex-compile-stack.md`). Only what is used takes memory.
const COMPILE_STACK: usize = 8 * 1024 * 1024;

/// Runs `compile`, which compiles `regexes`. regex-automata recurses into each level of a regex, and a
/// stack that is too small ends the process. A nested regex is therefore compiled on a thread of its
/// own, whatever stack the caller has left. Only groups and repetitions nest, so a regex is at most a few
/// levels deep for each `(`, `*`, `+`, `?` and `{` in it.
///
/// Every pattern regex is compiled in here, on core and edge alike.
///
/// # Panics
/// When the system gives no thread: the job fails, and the regex isn't taken for one too large to
/// build.
pub fn compiling<T: Send>(regexes: &[impl AsRef<str>], compile: impl FnOnce() -> T + Send) -> T {
    let levels = |r: &str| r.bytes().filter(|b| b"(*+?{".contains(b)).count();
    if regexes.iter().all(|r| levels(r.as_ref()) <= FEW_LEVELS) {
        return compile();
    }
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new()
            .name("regex".into())
            .stack_size(COMPILE_STACK)
            .spawn_scoped(scope, compile);
        match thread.map(std::thread::ScopedJoinHandle::join) {
            Ok(Ok(compiled)) => compiled,
            Ok(Err(panic)) => std::panic::resume_unwind(panic),
            #[expect(clippy::panic, reason = "as std::thread::spawn does")]
            Err(e) => panic!("no thread to compile a regex on: {e}"),
        }
    })
}

/// Bytes of ordinary names, and so of IPv4 text.
pub const ORDINARY_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_.";
/// Bytes of an IPv4 address's text.
pub(crate) const IPV4_TEXT: &[u8] = b"0123456789.";
/// Bytes of IPv6 text as Go writes it. No ordinary name holds a `:`, which `^` matches.
pub(crate) const IPV6_TEXT: &[u8] = b"0123456789abcdef:";

/// The kinds of what can come next in a text: a byte of a word, another byte, or its end.
const WORD: u8 = 1;
const OTHER: u8 = 2;
const END: u8 = 4;

fn kind(b: u8) -> u8 {
    if b.is_ascii_alphanumeric() || b == b'_' {
        WORD
    } else {
        OTHER
    }
}

/// Where a walk over an NFA is: at a state, after some text.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Place {
    state: StateID,
    /// Bytes read of the prefix, and one more once a byte of the alphabet was read.
    read: usize,
    /// The kind of the last byte, `END` at the start of the text.
    before: u8,
    /// What can still come next: the assertions passed here rule out some.
    after: u8,
}

/// The kinds of `after` that an assertion leaves open, after a byte of the kind `before`. `None` for one
/// that Go's syntax doesn't have.
fn kinds_past(look: Look, before: u8, after: u8) -> Option<u8> {
    let boundary = if before == WORD { OTHER | END } else { WORD };
    Some(match look {
        Look::Start | Look::StartLF if before == END => after,
        Look::Start | Look::StartLF => 0,
        Look::End | Look::EndLF => after & END,
        Look::WordAscii => after & boundary,
        Look::WordAsciiNegate => after & !boundary,
        _ => return None,
    })
}

/// Can `nfa` match some text of `prefix` and one or more bytes of `alphabet`? Exact, without building
/// a DFA: each way through the NFA spells a text, so it is enough to visit each state once for each
/// kind of byte beside it. A unit of the budget is a place visited. No text may hold a `\n`. `None`
/// for an assertion that Go's syntax doesn't have.
pub(crate) fn can_match_text(
    nfa: &thompson::NFA,
    prefix: &[u8],
    alphabet: &[u8],
    budget: &mut Budget,
) -> Result<Option<bool>, Exhausted> {
    // The bytes that can follow a place, and the kinds these leave open.
    let bytes = |read: usize| prefix.get(read).map_or(alphabet, std::slice::from_ref);
    let kinds = |read: usize| {
        let end = if read > prefix.len() { END } else { 0 };
        bytes(read).iter().fold(end, |kinds, b| kinds | kind(*b))
    };
    let mut stack = vec![Place {
        state: nfa.start_unanchored(),
        read: 0,
        before: END,
        after: kinds(0),
    }];
    let mut seen = std::collections::HashSet::new();
    while let Some(at) = stack.pop() {
        if at.after == 0 || !seen.insert(at) {
            continue;
        }
        budget.spend(1)?;
        let to = |state: StateID| Place { state, ..at };
        // The places after a byte from `start` to `end`: one of each kind stands for all.
        let mut step = |start: u8, end: u8, state: StateID| {
            for next in [WORD, OTHER] {
                let mut bytes = bytes(at.read).iter();
                if at.after & next != 0 && bytes.any(|b| (start..=end).contains(b) && kind(*b) == next) {
                    let read = at.read.saturating_add(1).min(prefix.len().saturating_add(1));
                    stack.push(Place {
                        state,
                        read,
                        before: next,
                        after: kinds(read),
                    });
                }
            }
        };
        match nfa.state(at.state) {
            State::ByteRange { trans: t } => step(t.start, t.end, t.next),
            State::Sparse(sparse) => sparse
                .transitions
                .iter()
                .for_each(|t| step(t.start, t.end, t.next)),
            State::Dense(dense) => {
                for (b, next) in (0..=u8::MAX).zip(&dense.transitions) {
                    if *next != StateID::ZERO {
                        step(b, b, *next);
                    }
                }
            }
            State::Look { look, next } => {
                let Some(after) = kinds_past(*look, at.before, at.after) else {
                    return Ok(None);
                };
                stack.push(Place { after, ..to(*next) });
            }
            State::Capture { next, .. } => stack.push(to(*next)),
            State::Union { alternates } => stack.extend(alternates.iter().map(|s| to(*s))),
            State::BinaryUnion { alt1, alt2 } => stack.extend([to(*alt1), to(*alt2)]),
            State::Fail => {}
            State::Match { .. } => return Ok(Some(true)),
        }
    }
    Ok(Some(false))
}

/// Builds the NFA of `regex` within `nfa_limit` bytes.
pub(crate) fn build_nfa(regex: &str, nfa_limit: usize) -> Option<thompson::NFA> {
    let config = thompson::Config::new().nfa_size_limit(Some(nfa_limit));
    compiling(&[regex], || {
        thompson::Compiler::new()
            .syntax(syntax_config())
            .configure(config)
            .build(regex)
            .ok()
    })
}

/// Bounds for one overlap proof (states explored); past them the proof answers "overlaps".
const OVERLAP_STATE_LIMIT: usize = 200_000;

/// The lazy-DFA cache of one overlap automaton. A proof that would need more states (the cache
/// would be cleared) answers "overlaps" (sound), so an automaton never holds more.
pub const OVERLAP_CACHE_BYTES: usize = 256 * 1024;

/// The work of building an automaton of `bytes`, or `None` for one that is too large, which takes as long as
/// the largest.
pub(crate) fn building_work(bytes: Option<usize>) -> u64 {
    let bytes = u64::try_from(bytes.unwrap_or(NFA_SIZE_LIMIT)).unwrap_or(u64::MAX);
    17_500u64.saturating_add(bytes / 3)
}

/// The work of reading a pattern's text, however small the automaton is that comes of it. Classes such as
/// `\pL` take about twice as long.
pub(crate) fn reading_work(pattern: &str) -> u64 {
    u64::try_from(pattern.len())
        .unwrap_or(u64::MAX)
        .saturating_mul(100)
}

/// The most work of running a regex whose automaton takes `bytes` on a text of `len` bytes: it can have to
/// follow most of its states at every byte. Few need a hundredth of that, but nothing tells which.
pub(crate) fn running_work(bytes: usize, len: usize) -> u64 {
    let most = bytes.saturating_mul(len) / 25;
    u64::try_from(most).unwrap_or(u64::MAX).saturating_add(1)
}

/// The work of a place that [`can_match_text`] visits.
const PLACE_WORK: u64 = 10;

/// Can the pattern `spec` match some text of its match target's prefix and one or more bytes of one of
/// `alphabets`? True for one that is too large.
pub(crate) fn may_match(
    spec: &PatternSpec,
    alphabets: &[&[u8]],
    budget: &mut Budget,
) -> Result<bool, Exhausted> {
    let nfa = match ascii_nfa(spec, budget)? {
        Automaton::Built(nfa) => nfa,
        Automaton::Nothing => return Ok(false),
        Automaton::Everything | Automaton::TooLarge => return Ok(true),
    };
    let mut places = Budget::new(budget.left / PLACE_WORK);
    let mut matches = Ok(false);
    for alphabet in alphabets {
        matches = can_match_text(&nfa, prefix_of(spec.target), alphabet, &mut places)
            .map(|matches| matches.unwrap_or(true));
        if matches != Ok(false) {
            break;
        }
    }
    budget.spend(places.spent().saturating_mul(PLACE_WORK))?;
    matches
}

/// The automaton of a pattern for ASCII texts.
enum Automaton {
    Nothing,
    Everything,
    TooLarge,
    Built(thompson::NFA),
}

fn ascii_nfa(spec: &PatternSpec, budget: &mut Budget) -> Result<Automaton, Exhausted> {
    budget.spend(reading_work(&spec.source))?;
    match spec.form {
        PatternForm::All => return Ok(Automaton::Everything),
        PatternForm::Nothing => return Ok(Automaton::Nothing),
        PatternForm::Text(_) | PatternForm::Regex(_) => {}
    }
    // One that Go refuses matches nothing.
    let Ok(regex) = pattern_ascii_regex(&spec.source) else {
        return Ok(Automaton::Nothing);
    };
    let nfa = build_nfa(&regex, NFA_SIZE_LIMIT);
    budget.spend(building_work(nfa.as_ref().map(thompson::NFA::memory_usage)))?;
    Ok(nfa.map_or(Automaton::TooLarge, Automaton::Built))
}

/// Work a bounded scan may still spend: one unit for each automaton transition, key or rule pair visited, and
/// more for what takes longer ([`building_work`], [`running_work`], [`Transitions`]). A unit is about 7 ns.
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    left: u64,
    spent: u64,
}

/// The budget ran out: the proof didn't finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exhausted;

impl Budget {
    pub fn new(units: u64) -> Budget {
        Budget {
            left: units,
            spent: 0,
        }
    }

    /// Spends `n` units, or fails when fewer are left.
    pub fn spend(&mut self, n: u64) -> Result<(), Exhausted> {
        if self.left < n {
            self.spent = self.spent.saturating_add(self.left);
            self.left = 0;
            return Err(Exhausted);
        }
        self.left = self.left.saturating_sub(n);
        self.spent = self.spent.saturating_add(n);
        Ok(())
    }

    /// Units spent so far.
    pub fn spent(&self) -> u64 {
        self.spent
    }
}

/// What an overlap proof can say about a pattern. Proofs run over [`ORDINARY_ALPHABET`], and over
/// [`IPV6_TEXT`] for addresses. Names with other bytes are left out: a pattern that only names with `#` or
/// `/` bytes can trigger (`@@/\.(gif|png)#…/`) cancels nothing a resolver sees.
pub enum Overlap {
    /// The pattern matches no ordinary text (Go refuses its regex, or a bare `^`).
    Never,
    /// Taken as matching any text: it matches everything, or its automaton is over the limits.
    Always,
    /// Its lazy search automaton.
    Lazy(Box<LazyPattern>),
}

/// A pattern's lazy DFA over its match target, for overlap proofs: states are built only as a
/// proof reaches them, within [`OVERLAP_CACHE_BYTES`] (no dense DFA: building one cost up to
/// 0.1 s per pattern; review round 2, CC3). A search automaton (unanchored, for
/// [`patterns_overlap`]) or an anchored one, for the subtree proofs ([`Overlap::subtree_entry`]):
/// an anchored automaton dies once a match can't continue, so a walk over a key stops after a few
/// bytes instead of reading every key to its end.
pub struct LazyPattern {
    dfa: hybrid::dfa::DFA,
    cache: hybrid::dfa::Cache,
    /// A search automaton: the state after the match target's fixed prefix.
    start: LazyStateID,
    anchored: bool,
    target: MatchTarget,
    /// Bytes it holds (its NFA and cache bound).
    bytes: usize,
    transitions: Transitions,
}

/// Where a pattern's anchored automaton can be once a match has started before a key (in the
/// match target's prefix, in the labels before the key, or at the `.` before it) and read up to
/// the key: the entry into a key's subtree. Matches starting inside the key are another proof
/// ([`KeyMatcher`]).
pub enum SubtreeEntry {
    /// It can match before reaching the key: it overlaps every subtree.
    Always,
    States(Vec<LazyStateID>),
}

/// What the transitions of a lazy DFA cost.
struct Transitions {
    /// A transition that isn't known yet is worked out from as many of the NFA's states as all of them.
    nfa_states: u64,
    /// Those from match states that are known, by class of byte, since the cache was last cleared: the DFA doesn't tell.
    after_match: std::collections::HashSet<(LazyStateID, u8)>,
    clears: usize,
}

impl Transitions {
    fn of(nfa: &thompson::NFA) -> Transitions {
        Transitions {
            nfa_states: u64::try_from(nfa.states().len()).unwrap_or(u64::MAX),
            after_match: std::collections::HashSet::new(),
            clears: 0,
        }
    }

    /// The work of the transition from `s` on `b`: one unit when it is known.
    fn work(&mut self, dfa: &hybrid::dfa::DFA, cache: &hybrid::dfa::Cache, s: LazyStateID, b: u8) -> u64 {
        if self.clears != cache.clear_count() {
            self.clears = cache.clear_count();
            self.after_match.clear();
        }
        let known = s.is_dead()
            || if s.is_tagged() {
                !self.after_match.insert((s, dfa.byte_classes().get(b)))
            } else {
                !dfa.next_state_untagged(cache, s, b).is_unknown()
            };
        if known {
            1
        } else {
            (self.nfa_states / 2).saturating_add(1)
        }
    }
}

/// One transition: `None` when the automaton can't decide (its cache is full, or a quit byte),
/// which proofs take as "overlaps".
fn next(
    p: &mut LazyPattern,
    s: LazyStateID,
    b: u8,
    budget: &mut Budget,
) -> Result<Option<LazyStateID>, Exhausted> {
    budget.spend(p.transitions.work(&p.dfa, &p.cache, s, b))?;
    match p.dfa.next_state(&mut p.cache, s, b) {
        Ok(t) if t.is_quit() || t.is_unknown() => Ok(None),
        Ok(t) => Ok(Some(t)),
        Err(_) => Ok(None),
    }
}

fn eoi(p: &mut LazyPattern, s: LazyStateID, budget: &mut Budget) -> Result<Option<LazyStateID>, Exhausted> {
    budget.spend(1)?;
    match p.dfa.next_eoi_state(&mut p.cache, s) {
        Ok(t) if t.is_quit() || t.is_unknown() => Ok(None),
        Ok(t) => Ok(Some(t)),
        Err(_) => Ok(None),
    }
}

pub(crate) fn prefix_of(target: MatchTarget) -> &'static [u8] {
    match target {
        MatchTarget::Host => b"",
        MatchTarget::HttpHost => URL_PREFIX.as_bytes(),
    }
}

impl Overlap {
    /// The search-automaton view of a pattern rule ([`patterns_overlap`]).
    pub fn of(spec: &PatternSpec, budget: &mut Budget) -> Result<Overlap, Exhausted> {
        Self::build(spec, false, budget)
    }

    /// The anchored view, for the subtree proofs ([`Overlap::subtree_entry`]).
    pub fn anchored(spec: &PatternSpec, budget: &mut Budget) -> Result<Overlap, Exhausted> {
        Self::build(spec, true, budget)
    }

    /// Building it spends [`reading_work`] and [`building_work`].
    fn build(spec: &PatternSpec, anchored: bool, budget: &mut Budget) -> Result<Overlap, Exhausted> {
        let nfa = match ascii_nfa(spec, budget)? {
            Automaton::Nothing => return Ok(Overlap::Never),
            Automaton::Everything | Automaton::TooLarge => return Ok(Overlap::Always),
            Automaton::Built(nfa) => nfa,
        };
        let transitions = Transitions::of(&nfa);
        let nfa_bytes = nfa.memory_usage();
        let Ok(dfa) = hybrid::dfa::DFA::builder()
            .configure(
                hybrid::dfa::Config::new()
                    .cache_capacity(OVERLAP_CACHE_BYTES)
                    .minimum_cache_clear_count(Some(0))
                    .unicode_word_boundary(true),
            )
            .build_from_nfa(nfa)
        else {
            return Ok(Overlap::Always);
        };
        let mut cache = dfa.create_cache();
        let cfg = start::Config::new().anchored(Anchored::No).look_behind(None);
        let Ok(start) = dfa.start_state(&mut cache, &cfg) else {
            return Ok(Overlap::Always);
        };
        let mut p = LazyPattern {
            dfa,
            cache,
            start,
            anchored,
            target: spec.target,
            bytes: nfa_bytes.saturating_add(OVERLAP_CACHE_BYTES),
            transitions,
        };
        if !anchored {
            let mut state = p.start;
            for &b in prefix_of(spec.target) {
                match next(&mut p, state, b, budget)? {
                    Some(t) if !t.is_match() => state = t,
                    _ => return Ok(Overlap::Always),
                }
            }
            p.start = state;
        }
        Ok(Overlap::Lazy(Box::new(p)))
    }

    /// Bytes its automaton may hold.
    pub fn bytes(&self) -> usize {
        match self {
            Overlap::Lazy(p) => p.bytes,
            _ => 0,
        }
    }

    /// Its entry into a key's subtree ([`LazyPattern::subtree_entry`]); `Always` for a search
    /// automaton (build it with [`Overlap::anchored`]).
    pub fn subtree_entry(&mut self, budget: &mut Budget) -> Result<SubtreeEntry, Exhausted> {
        match self {
            Overlap::Never => Ok(SubtreeEntry::States(Vec::new())),
            Overlap::Always => Ok(SubtreeEntry::Always),
            Overlap::Lazy(p) if !p.anchored => Ok(SubtreeEntry::Always),
            Overlap::Lazy(p) => p.subtree_entry(budget),
        }
    }

    /// True when a match that started before `key` continues into it and ends in it or at its end
    /// ([`LazyPattern::matches_below`]).
    pub fn matches_below(
        &mut self,
        entry: &SubtreeEntry,
        key: &[u8],
        budget: &mut Budget,
    ) -> Result<bool, Exhausted> {
        match self {
            Overlap::Never => Ok(false),
            Overlap::Always => Ok(true),
            Overlap::Lazy(p) => p.matches_below(entry, key, budget),
        }
    }

    /// The bytes a key can start with and still be matched from `entry` (a prefilter for
    /// [`Overlap::matches_below`]); every byte for [`SubtreeEntry::Always`].
    pub fn live_first_bytes(
        &mut self,
        entry: &SubtreeEntry,
        budget: &mut Budget,
    ) -> Result<Vec<u8>, Exhausted> {
        let (Overlap::Lazy(p), SubtreeEntry::States(states)) = (self, entry) else {
            return Ok(match entry {
                SubtreeEntry::Always => ORDINARY_ALPHABET.to_vec(),
                SubtreeEntry::States(_) => Vec::new(),
            });
        };
        let mut out = Vec::new();
        for &b in ORDINARY_ALPHABET {
            for &s in states {
                match next(p, s, b, budget)? {
                    Some(t) if t.is_dead() && !t.is_match() => {}
                    _ => {
                        out.push(b);
                        break;
                    }
                }
            }
        }
        Ok(out)
    }
}

impl LazyPattern {
    /// The anchored automaton's states once a match has started before a key and read up to it:
    /// started anywhere in the match target's prefix (`http://`), in the labels before the key
    /// (any ordinary text, with any ordinary byte, the prefix's last byte or the start of text
    /// before it), or at the `.`; then read the rest of that text and the `.`. Sound: every
    /// ordinary name's leading labels are covered. A match on the way means every subtree.
    pub fn subtree_entry(&mut self, budget: &mut Budget) -> Result<SubtreeEntry, Exhausted> {
        let prefix = prefix_of(self.target);
        let mut seeds: Vec<LazyStateID> = Vec::new();
        let start_at = |p: &mut LazyPattern, lb: Option<u8>| -> Option<LazyStateID> {
            let cfg = start::Config::new().anchored(Anchored::Yes).look_behind(lb);
            p.dfa.start_state(&mut p.cache, &cfg).ok()
        };
        // Starts inside the prefix, reading its rest.
        for i in 0..prefix.len() {
            let lb = i.checked_sub(1).and_then(|j| prefix.get(j).copied());
            let Some(mut s) = start_at(self, lb) else {
                return Ok(SubtreeEntry::Always);
            };
            for &b in prefix.get(i..).unwrap_or(&[]) {
                match next(self, s, b, budget)? {
                    None => return Ok(SubtreeEntry::Always),
                    Some(t) if t.is_match() => return Ok(SubtreeEntry::Always),
                    Some(t) => s = t,
                }
            }
            if !s.is_dead() {
                seeds.push(s);
            }
        }
        // Starts in the labels before the key, or at its `.`.
        let first_lb = prefix.last().copied();
        let lbs = std::iter::once(first_lb).chain(ORDINARY_ALPHABET.iter().map(|b| Some(*b)));
        for lb in lbs {
            let Some(s) = start_at(self, lb) else {
                return Ok(SubtreeEntry::Always);
            };
            if !s.is_dead() && !seeds.contains(&s) {
                seeds.push(s);
            }
        }
        let mut seen: std::collections::HashSet<LazyStateID> = seeds.iter().copied().collect();
        let mut queue: std::collections::VecDeque<LazyStateID> = seeds.into_iter().collect();
        let mut entry: Vec<LazyStateID> = Vec::new();
        while let Some(s) = queue.pop_front() {
            if s.is_match() {
                return Ok(SubtreeEntry::Always);
            }
            for &b in ORDINARY_ALPHABET {
                let t = match next(self, s, b, budget)? {
                    None => return Ok(SubtreeEntry::Always),
                    Some(t) if t.is_match() => return Ok(SubtreeEntry::Always),
                    Some(t) => t,
                };
                if t.is_dead() {
                    continue;
                }
                if b == b'.' {
                    entry.push(t);
                }
                if seen.insert(t) {
                    queue.push_back(t);
                }
            }
            if seen.len() > OVERLAP_STATE_LIMIT {
                return Ok(SubtreeEntry::Always);
            }
        }
        entry.sort_unstable();
        entry.dedup();
        Ok(SubtreeEntry::States(entry))
    }

    /// True when a match from [`LazyPattern::subtree_entry`] continues through `key` (dotted,
    /// ordinary labels) and ends in it or at its end.
    pub fn matches_below(
        &mut self,
        entry: &SubtreeEntry,
        key: &[u8],
        budget: &mut Budget,
    ) -> Result<bool, Exhausted> {
        let SubtreeEntry::States(states) = entry else {
            return Ok(true);
        };
        let mut cur: Vec<LazyStateID> = states.clone();
        for &b in key {
            let mut nx = Vec::with_capacity(cur.len());
            for &s in &cur {
                match next(self, s, b, budget)? {
                    None => return Ok(true),
                    Some(t) if t.is_match() => return Ok(true),
                    Some(t) if !t.is_dead() => nx.push(t),
                    Some(_) => {}
                }
            }
            if nx.is_empty() {
                return Ok(false);
            }
            nx.sort_unstable();
            nx.dedup();
            cur = nx;
        }
        for s in cur {
            match eoi(self, s, budget)? {
                None => return Ok(true),
                Some(t) if t.is_match() => return Ok(true),
                Some(_) => {}
            }
        }
        Ok(false)
    }
}

/// The patterns of a chunk whose match can start inside a key (preceded by its `.`): one
/// multi-pattern search over `.K` per key, so a key costs one scan whatever the number of
/// patterns. The other half of the subtree proof ([`SubtreeEntry`] covers matches starting before
/// the key).
pub struct KeyMatcher {
    /// `None` when there is nothing to search with.
    search: Option<KeySearch>,
    /// Pattern ids → chunk positions; positions it can't run (no automaton built) are in `always`.
    ids: Vec<usize>,
    /// Chunk positions taken as matching inside every key.
    pub always: Vec<usize>,
}

struct KeySearch {
    dfa: hybrid::dfa::DFA,
    cache: hybrid::dfa::Cache,
    transitions: Transitions,
}

/// The bytes of transitions a [`KeyMatcher`] keeps. Past them it starts over and works them out again.
const KEY_CACHE_BYTES: usize = OVERLAP_CACHE_BYTES * 8;

impl KeyMatcher {
    /// For the chunk's specs (`None`: not a pattern, never matches). Building it spends
    /// [`reading_work`] for each and [`building_work`].
    pub fn new(specs: &[Option<PatternSpec>], budget: &mut Budget) -> Result<KeyMatcher, Exhausted> {
        let mut ids = Vec::new();
        let mut srcs = Vec::new();
        let mut always = Vec::new();
        for (ci, spec) in specs.iter().enumerate() {
            let Some(spec) = spec else { continue };
            budget.spend(reading_work(&spec.source))?;
            match spec.form {
                PatternForm::All => always.push(ci),
                PatternForm::Nothing => {}
                PatternForm::Text(_) | PatternForm::Regex(_) => {
                    if let Ok(regex) = pattern_ascii_regex(&spec.source) {
                        ids.push(ci);
                        srcs.push(regex);
                    }
                }
            }
        }
        let mut search = None;
        if !srcs.is_empty() {
            let limit = NFA_SIZE_LIMIT.saturating_mul(8);
            let regexes = &srcs;
            let nfa = compiling(regexes, || {
                thompson::Compiler::new()
                    .syntax(syntax_config())
                    .configure(thompson::Config::new().nfa_size_limit(Some(limit)))
                    .build_many(regexes)
                    .ok()
            });
            let bytes = nfa.as_ref().map_or(limit, thompson::NFA::memory_usage);
            budget.spend(building_work(Some(bytes)))?;
            search = nfa.and_then(KeySearch::of);
            if search.is_none() {
                // Too large together: every one is taken as matching (sound).
                always.append(&mut ids);
            }
        }
        Ok(KeyMatcher { search, ids, always })
    }

    /// The chunk positions of the patterns with a match starting inside `key` (`text` is `.` and
    /// the key's text). Spends one unit per byte and match, and more for the
    /// transitions it works out.
    pub fn starting_inside(&mut self, text: &str, budget: &mut Budget) -> Result<Vec<usize>, Exhausted> {
        let mut out = self.always.clone();
        let Some((dot, key)) = text.as_bytes().split_first() else {
            return Ok(out);
        };
        let Some(search) = self.search.as_mut().filter(|_| !key.is_empty()) else {
            return Ok(out);
        };
        match search.matches(*dot, key, budget)? {
            Some(found) => out.extend(found.iter().filter_map(|id| self.ids.get(*id))),
            None => out.extend(&self.ids),
        }
        Ok(out)
    }
}

impl KeySearch {
    fn of(nfa: thompson::NFA) -> Option<KeySearch> {
        let transitions = Transitions::of(&nfa);
        let dfa = hybrid::dfa::DFA::builder()
            .configure(
                hybrid::dfa::Config::new()
                    .match_kind(MatchKind::All)
                    .cache_capacity(KEY_CACHE_BYTES)
                    .skip_cache_capacity_check(true)
                    .unicode_word_boundary(true),
            )
            .build_from_nfa(nfa)
            .ok()?;
        let cache = dfa.create_cache();
        Some(KeySearch {
            dfa,
            cache,
            transitions,
        })
    }

    /// The ids of the patterns that match somewhere in `key`, after the byte `before` it. `None` when the
    /// automaton can't tell.
    fn matches(
        &mut self,
        before: u8,
        key: &[u8],
        budget: &mut Budget,
    ) -> Result<Option<std::collections::BTreeSet<usize>>, Exhausted> {
        let start = start::Config::new()
            .anchored(Anchored::No)
            .look_behind(Some(before));
        let Ok(mut state) = self.dfa.start_state(&mut self.cache, &start) else {
            return Ok(None);
        };
        let mut found = std::collections::BTreeSet::new();
        // A match is known one byte after its end.
        for b in key.iter().map(Some).chain([None]) {
            let next = if let Some(&b) = b {
                budget.spend(self.transitions.work(&self.dfa, &self.cache, state, b))?;
                self.dfa.next_state(&mut self.cache, state, b)
            } else {
                budget.spend(1)?;
                self.dfa.next_eoi_state(&mut self.cache, state)
            };
            let Ok(next) = next else { return Ok(None) };
            if next.is_quit() {
                return Ok(None);
            }
            if next.is_match() {
                let patterns = 0..self.dfa.match_len(&self.cache, next);
                budget.spend(u64::try_from(patterns.len()).unwrap_or(u64::MAX))?;
                found.extend(patterns.map(|i| self.dfa.match_pattern(&self.cache, next, i).as_usize()));
            }
            if next.is_dead() {
                break;
            }
            state = next;
        }
        Ok(Some(found))
    }
}

/// The work of looking up a pair of states in [`patterns_overlap`].
const PAIR_WORK: u64 = 2;

/// True when two patterns can both match the text of one ordinary name or address (an
/// over-approximation: any text of their bytes stands for one). Over the proof limits: true.
pub fn patterns_overlap(a: &mut Overlap, b: &mut Overlap, budget: &mut Budget) -> Result<bool, Exhausted> {
    Ok(overlap_over(a, b, ORDINARY_ALPHABET, budget)? || overlap_over(a, b, IPV6_TEXT, budget)?)
}

fn overlap_over(
    a: &mut Overlap,
    b: &mut Overlap,
    alphabet: &[u8],
    budget: &mut Budget,
) -> Result<bool, Exhausted> {
    let (a, b) = match (a, b) {
        (Overlap::Never, _) | (_, Overlap::Never) => return Ok(false),
        (Overlap::Always, _) | (_, Overlap::Always) => return Ok(true),
        (Overlap::Lazy(a), Overlap::Lazy(b)) => (a, b),
    };
    let start = (a.start, false, b.start, false);
    let mut seen = std::collections::HashSet::new();
    let mut queue = std::collections::VecDeque::new();
    seen.insert(start);
    queue.push_back((start, false));
    while let Some(((sa, ma, sb, mb), nonempty)) = queue.pop_front() {
        if nonempty {
            let fa = ma || eoi(a, sa, budget)?.is_none_or(|t| t.is_match());
            let fb = mb || eoi(b, sb, budget)?.is_none_or(|t| t.is_match());
            if fa && fb {
                return Ok(true);
            }
        }
        for &byte in alphabet {
            let (Some(ta), Some(tb)) = (next(a, sa, byte, budget)?, next(b, sb, byte, budget)?) else {
                return Ok(true);
            };
            let na = ma || ta.is_match();
            let nb = mb || tb.is_match();
            if na && nb {
                return Ok(true);
            }
            if (ta.is_dead() && !na) || (tb.is_dead() && !nb) {
                continue;
            }
            let st = (ta, na, tb, nb);
            budget.spend(PAIR_WORK)?;
            if seen.insert(st) {
                queue.push_back((st, true));
            }
        }
        if seen.len() > OVERLAP_STATE_LIMIT {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Builds a pattern's regex for matching, with the shared NFA limit. `Err` for a regex too large
/// to build (the compiler drops it and raises `bundle_guardrail`, bundles.md §2).
pub fn build_regex(
    regex: &str,
) -> Result<regex_automata::meta::Regex, Box<regex_automata::meta::BuildError>> {
    build_regex_within(regex, NFA_SIZE_LIMIT)
}

/// [`build_regex`] with another NFA limit.
pub(crate) fn build_regex_within(
    regex: &str,
    nfa_limit: usize,
) -> Result<regex_automata::meta::Regex, Box<regex_automata::meta::BuildError>> {
    let mut builder = regex_automata::meta::Regex::builder();
    builder.syntax(syntax_config()).configure(
        regex_automata::meta::Config::new()
            .nfa_size_limit(Some(nfa_limit))
            .hybrid_cache_capacity(2 * 1024 * 1024),
    );
    compiling(&[regex], move || builder.build(regex).map_err(Box::new))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adguard::pattern_rust_regex;

    /// Bytes a name's text form can hold: printable ASCII except `A`–`Z`; IP text is a
    /// subset.
    fn text_alphabet() -> Vec<u8> {
        (0x20u8..=0x7e).filter(|b| !b.is_ascii_uppercase()).collect()
    }

    fn cm(go_pattern: &str, alphabet: &[u8]) -> bool {
        let line = crate::Rule::from_stored("dns", "regex", go_pattern, crate::Flags::B_EXACT.bits(), "{}");
        let spec = line.unwrap().pattern_spec().unwrap();
        may_match(&spec, &[alphabet], &mut Budget::new(u64::MAX)).unwrap()
    }

    /// The walk over an NFA finds a match where some text of up to four bytes has one.
    #[test]
    fn walks_say_what_searches_say() {
        let looks = [
            "", "^", "$", r"\b", r"\B", "(?m)^", "(?m)$", r"\b\B", "$^", r"\B$",
        ];
        let parts = [
            "", "a", r"\.", "[a.]", "a?", r"\W*", "http:", "//a", "/", "(a|/|)",
        ];
        let texts = |alphabet: &str| -> Vec<String> {
            let mut texts = vec![String::new()];
            let mut from = 0;
            for _ in 0..4 {
                let to = texts.len();
                for i in from..to {
                    texts.extend(
                        alphabet
                            .chars()
                            .map(|c| format!("{}{c}", texts[i]))
                            .collect::<Vec<_>>(),
                    );
                }
                from = to;
            }
            texts.split_off(1)
        };
        let mut matched = [0; 2];
        for (first, last) in looks.iter().flat_map(|a| looks.iter().map(move |b| (a, b))) {
            for (part, end) in parts.iter().flat_map(|a| parts.iter().map(move |b| (a, b))) {
                let regex = pattern_rust_regex(&format!("/{first}{part}{last}{end}/")).unwrap();
                let nfa = build_nfa(&regex, NFA_SIZE_LIMIT).unwrap();
                let search = build_regex(&regex).unwrap();
                for prefix in ["", URL_PREFIX] {
                    for alphabet in ["a.", "a", "."] {
                        let texts = texts(alphabet);
                        let want = texts.iter().any(|t| search.is_match(&format!("{prefix}{t}")));
                        let mut budget = Budget::new(u64::MAX);
                        let got = can_match_text(&nfa, prefix.as_bytes(), alphabet.as_bytes(), &mut budget);
                        assert_eq!(got, Ok(Some(want)), "{regex} {prefix} {alphabet}");
                        matched[usize::from(want)] += 1;
                    }
                }
            }
        }
        assert!(matched.iter().all(|n| *n > 1000), "{matched:?}");
    }

    fn spec(pattern: &str) -> PatternSpec {
        let kind = if crate::adguard::is_regex_pattern(pattern) {
            "regex"
        } else {
            "pattern"
        };
        let rule = crate::Rule::from_stored("dns", kind, pattern, crate::Flags::B_EXACT.bits(), "{}");
        let rule = rule.unwrap_or_else(|e| panic!("{pattern}: {e:?}"));
        rule.pattern_spec().unwrap()
    }

    /// The search below a key finds what each pattern's own regex finds there.
    #[test]
    fn a_key_matcher_finds_what_each_regex_finds() {
        let patterns = [
            r"/ads/",
            r"/\.example$/",
            r"/^ads/",
            r"/\bx\b/",
            r"/\Ba\B/",
            r"/[a-c]{2,}\./",
            r"/k|\.org/",
            "/z*/",
            r"/\pL{4}/",
            "ads*.example^",
            "||tracker.",
            "|ads",
            "lan|",
            "x*y",
            r"/(?=x)/",
        ];
        let specs: Vec<Option<PatternSpec>> = patterns.iter().map(|p| Some(spec(p))).collect();
        let mut budget = Budget::new(u64::MAX);
        let mut matcher = KeyMatcher::new(&specs, &mut budget).unwrap();
        let mut hits = 0;
        for key in [
            "ads.example",
            "x.example.org",
            "a",
            "xaya",
            "tracker.lan",
            "ab.cabc.k",
            "my-x.y",
            "lan",
            "ads",
            "zz",
        ] {
            let text = format!(".{key}");
            let mut got = matcher.starting_inside(&text, &mut budget).unwrap();
            got.sort_unstable();
            let finds = |i: &usize| {
                let regex = specs[*i].as_ref().unwrap().regex();
                let input = regex_automata::Input::new(&text).range(1..);
                regex.is_some_and(|regex| build_regex(&regex).unwrap().find(input).is_some())
            };
            let want: Vec<usize> = (0..patterns.len()).filter(finds).collect();
            assert_eq!(got, want, "{key}");
            hits += got.len();
        }
        assert!(hits > 30, "{hits}");
    }

    /// A proof is charged for each transition it works out, and an automaton for its size, also when it is
    /// too large to build.
    #[test]
    fn work_is_charged_where_time_is_spent() {
        let building = |pattern: &str| {
            let mut budget = Budget::new(u64::MAX);
            Overlap::of(&spec(pattern), &mut budget).unwrap();
            budget.spent()
        };
        let (small, large) = (building("/ads/"), building("/([a-z]{30}[0-9]){30}x/"));
        assert!(small < 20_000 && large > small + 5_000, "{small} {large}");
        let too_large = format!("/^({}){{1000}}$/", "abcdefghijklmnopqrstuvwxyz".repeat(3));
        let too_large = building(&too_large);
        assert!(too_large > large, "{too_large}");
        // Also a long text that comes to a small automaton, or to none.
        for end in ["x", "(?=x)"] {
            let long = building(&format!("/^({}{end})$/", "a|".repeat(1_000)));
            assert!(long > 200_000, "{long}");
        }
        // As many bytes to search, and automata of about one size: one of them has to work out most of its
        // transitions anew.
        let searching = |pattern: &str| {
            let mut budget = Budget::new(u64::MAX);
            let mut matcher = KeyMatcher::new(&[Some(spec(pattern))], &mut budget).unwrap();
            let built = budget.spent();
            let key: String = (0..200u32)
                .map(|i| if i * i % 7 < 3 { 'a' } else { 'b' })
                .collect();
            matcher.starting_inside(&format!(".{key}"), &mut budget).unwrap();
            budget.spent() - built
        };
        let (known, new) = (searching("/c[ab]{150}c/"), searching("/a[ab]{150}c/"));
        assert!(new > 20 * known, "{known} {new}");
    }

    #[test]
    fn proofs() {
        let t = text_alphabet();
        assert!(cm("/[A-Z]{3}/", &t), "case-insensitive");
        assert!(cm("/\\p{L}+\\.example/", &t), "unicode class with ASCII letters");
        assert!(!cm("/\\p{Greek}/", &t));
        assert!(cm("/\\p{Cyrillic}|a/", &t));
        assert!(!cm("/[^\\x00-\\x7f]/", &t));
        assert!(!cm("/a\\nb/", &t));
        assert!(cm("/[!]/", &t));
        assert!(!cm("/[!]/", ORDINARY_ALPHABET));
        assert!(cm("/^ads\\./", ORDINARY_ALPHABET));
        assert!(!cm("/^https?:\\/\\//", ORDINARY_ALPHABET));
    }
}
