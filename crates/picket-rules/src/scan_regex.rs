//! The regexes of the patterns that a scan of exceptions tries on names and addresses, with a charge for
//! building and running them.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::adguard::{is_regex_pattern, pattern_ascii_regex};
use crate::analysis::{Exhausted, NFA_SIZE_LIMIT, build_nfa, building_work, reading_work, running_work};
use crate::matcher::{PATTERN_CACHE_GROWTH, PatternRegex, RegexProvider};
use crate::rule::{PatternForm, Rule};

/// The most memory a regex takes: its own, a fresh cache and the growth allowed past it.
fn most_bytes(regex: &PatternRegex) -> usize {
    regex.resident_cost().saturating_add(PATTERN_CACHE_GROWTH)
}

/// For a matcher that is asked about ASCII texts alone, which names and addresses are: the regexes are
/// built without the runes that only other texts hold.
#[derive(Default)]
pub(crate) struct ScanRegexes {
    /// By the text a matcher asks with, each with the bytes of its automaton.
    built: HashMap<String, (PatternRegex, usize)>,
    /// The work of the runs since [`ScanRegexes::take_work`].
    work: AtomicU64,
}

impl ScanRegexes {
    /// Builds the regexes of `rules` within `room` bytes, each charged with `spend` as soon as it is built.
    /// Returns the positions of those that are too large, or that there is no room for: they match nothing.
    pub(crate) fn of(
        rules: &[Rule],
        room: usize,
        mut spend: impl FnMut(u64) -> Result<(), Exhausted>,
    ) -> Result<(ScanRegexes, Vec<usize>), Exhausted> {
        let mut regexes = ScanRegexes::default();
        let mut left_out = Vec::new();
        let mut held = 0usize;
        for (i, rule) in rules.iter().enumerate().filter(|(_, r)| is_regex_pattern(&r.key)) {
            spend(reading_work(&rule.key))?;
            let Some(PatternForm::Regex(text)) = rule.pattern_spec().map(|s| s.form) else {
                continue;
            };
            if regexes.built.contains_key(&text) {
                continue;
            }
            if held >= room {
                left_out.push(i);
                continue;
            }
            let regex = pattern_ascii_regex(&rule.key).ok();
            let regex = regex.and_then(|r| {
                let nfa = build_nfa(&r, NFA_SIZE_LIMIT)?;
                Some((PatternRegex::build(&r)?, nfa.memory_usage()))
            });
            spend(building_work(regex.as_ref().map(|(r, _)| most_bytes(r))))?;
            match regex {
                Some(regex) if held.saturating_add(most_bytes(&regex.0)) <= room => {
                    held = held.saturating_add(most_bytes(&regex.0));
                    regexes.built.insert(text, regex);
                }
                _ => left_out.push(i),
            }
        }
        Ok((regexes, left_out))
    }

    /// The work of the runs since the last call.
    pub(crate) fn take_work(&self) -> u64 {
        self.work.swap(0, Ordering::Relaxed)
    }
}

impl RegexProvider for ScanRegexes {
    fn is_match(&self, source: &str, haystack: &str) -> bool {
        self.built.get(source).is_some_and(|(regex, bytes)| {
            let work = running_work(*bytes, haystack.len());
            self.work.fetch_add(work, Ordering::Relaxed);
            regex.is_match(haystack)
        })
    }
}
