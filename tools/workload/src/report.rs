//! Statistics over samples, the summary over repeated runs, and the comparison of two summaries.
//!
//! **Noise and regressions.** Every metric is reduced to one number per run; a summary keeps
//! each metric's median, minimum, maximum and spread (`(max - min) / median`) over the repeats.
//! [`compare`] calls a difference a regression (or an improvement) only when all hold:
//!
//! - each side has at least [`MIN_RUNS`] values of the metric,
//! - the medians differ by more than the noise band: the larger of [`MIN_NOISE_PCT`] and the two
//!   summaries' own spreads (a base of zero has no relative band: any non-zero value can count),
//! - and the two summaries' ranges don't overlap.
//!
//! Anything else is "within noise". With 3 repeats a single disturbed run widens the spread
//! rather than moving the median, so a contended run makes the comparison conservative (fewer
//! calls), never an invented regression. Phases where other processes used CPU are flagged
//! ([`CONTENDED_FOREIGN_CPU`]) so a reader can discount them.
//!
//! **What it can and can't see.** Two sets of runs from the same build still separate
//! completely by chance, with probability [`chance_separation`] per metric (10% for 3 against
//! 3; under 1% for 5 against 5), and the comparison prints that rate and the count it implies
//! over every metric compared. The band filters most such splits; treat a lone call at 3 runs as
//! a candidate to rerun with more. Each summary also prints, per metric, the smallest change the
//! rule could call against a build as noisy as itself ([`detectable_pct`]).
//!
//! **Timeouts** count in the latency percentiles at [`crate::load::TIMEOUT`], the most a query
//! is waited for: an edge that drops queries gets slower percentiles, not better ones.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::dns::Outcome;
use crate::load::{Kind, Recorded, Sample};
use crate::procstat;

/// The smallest difference [`compare`] calls a change, in percent.
pub const MIN_NOISE_PCT: f64 = 5.0;
/// The fewest runs on each side before [`compare`] calls anything.
pub const MIN_RUNS: usize = 3;
/// A phase is contended when other processes used this many cores on average.
pub const CONTENDED_FOREIGN_CPU: f64 = 0.25;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LatencyStats {
    /// Answered queries. The figures below are over these and the timeouts, each timeout at
    /// [`crate::load::TIMEOUT`].
    pub answered: u64,
    pub timeouts: u64,
    pub mean_us: f64,
    pub p50_us: u32,
    pub p90_us: u32,
    pub p99_us: u32,
    pub p999_us: u32,
    pub max_us: u32,
}

/// The nearest-rank percentile `p` of `sorted`.
pub fn pct(sorted: &[u32], p: f64) -> u32 {
    if sorted.is_empty() {
        return 0;
    }
    // ceil(p% of n) without a float-to-integer cast: the smallest rank whose share reaches p.
    let n = sorted.len();
    let rank = (1..=n).find(|r| to_f64(*r) * 100.0 >= p * to_f64(n)).unwrap_or(n);
    sorted[rank - 1]
}

fn to_f64(v: usize) -> f64 {
    procstat::to_f64(u64::try_from(v).unwrap_or(u64::MAX))
}

/// The timeout as a latency, in microseconds.
fn timeout_us() -> u32 {
    u32::try_from(crate::load::TIMEOUT.as_micros()).unwrap_or(u32::MAX)
}

pub fn latency<'a>(samples: impl Iterator<Item = &'a Sample>) -> LatencyStats {
    let mut v = Vec::new();
    let mut timeouts = 0;
    for s in samples {
        if s.outcome == Outcome::Timeout {
            timeouts += 1;
            v.push(timeout_us());
        } else {
            v.push(s.latency_us.min(timeout_us()));
        }
    }
    v.sort_unstable();
    let mean = if v.is_empty() {
        0.0
    } else {
        v.iter().map(|x| f64::from(*x)).sum::<f64>() / to_f64(v.len())
    };
    LatencyStats {
        answered: u64::try_from(v.len()).unwrap_or(u64::MAX) - timeouts,
        timeouts,
        mean_us: mean,
        p50_us: pct(&v, 50.0),
        p90_us: pct(&v, 90.0),
        p99_us: pct(&v, 99.0),
        p999_us: pct(&v, 99.9),
        max_us: v.last().copied().unwrap_or(0),
    }
}

/// One DNS load's figures.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DnsFigures {
    pub secs: f64,
    pub sent: u64,
    pub send_errors: u64,
    pub sent_qps: f64,
    pub answered_qps: f64,
    pub latency: LatencyStats,
    /// How far behind schedule the open-loop generator sent (the harness's own delay).
    pub send_lag_p99_us: u32,
    pub send_lag_max_us: u32,
    /// Answered with REFUSED (the edge's per-client admission limits).
    pub refused: u64,
    pub by_kind: BTreeMap<String, LatencyStats>,
    pub outcomes: BTreeMap<String, u64>,
    /// Per query kind, answers other than the one its kind should get (a block that didn't
    /// block, an allowed name blocked, an error or a timeout).
    pub unexpected: BTreeMap<String, u64>,
}

pub fn dns_figures(r: &Recorded) -> DnsFigures {
    figures_of(r, &r.samples)
}

/// [`DnsFigures`] over a subset of a load's samples (e.g. a window around an activation).
pub fn figures_of(r: &Recorded, samples: &[Sample]) -> DnsFigures {
    let lat = latency(samples.iter());
    let mut by_kind = BTreeMap::new();
    let mut unexpected = BTreeMap::new();
    for k in Kind::ALL {
        let of: Vec<&Sample> = samples.iter().filter(|s| s.kind == k).collect();
        if of.is_empty() {
            continue;
        }
        by_kind.insert(k.name().to_string(), latency(of.iter().copied()));
        let bad = count(of.iter().filter(|s| !s.as_expected()));
        unexpected.insert(k.name().to_string(), bad);
    }
    let mut outcomes = BTreeMap::new();
    for o in Outcome::ALL {
        let n = count(samples.iter().filter(|s| s.outcome == o));
        if n > 0 {
            outcomes.insert(o.name().to_string(), n);
        }
    }
    let secs = r.secs.max(1e-9);
    let mut lags: Vec<u32> = samples.iter().map(|s| s.lag_us).collect();
    lags.sort_unstable();
    DnsFigures {
        send_lag_p99_us: pct(&lags, 99.0),
        send_lag_max_us: lags.last().copied().unwrap_or(0),
        refused: count(samples.iter().filter(|s| s.outcome == Outcome::Refused)),
        secs: r.secs,
        sent: r.sent,
        send_errors: r.send_errors,
        sent_qps: procstat::to_f64(r.sent) / secs,
        answered_qps: procstat::to_f64(lat.answered) / secs,
        latency: lat,
        by_kind,
        outcomes,
        unexpected,
    }
}

fn count<T>(it: impl Iterator<Item = T>) -> u64 {
    u64::try_from(it.count()).unwrap_or(u64::MAX)
}

/// Whether a lower or a higher value is better.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Better {
    Lower,
    Higher,
    /// Recorded for context; never called a regression.
    Info,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MetricSummary {
    pub better: Better,
    pub unit: String,
    pub median: f64,
    pub min: f64,
    pub max: f64,
    /// `(max - min) / median`, in percent.
    pub spread_pct: f64,
    pub values: Vec<f64>,
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(f64::total_cmp);
    match v.len() {
        0 => f64::NAN,
        n if n % 2 == 1 => v[n / 2],
        n => (v[n / 2 - 1] + v[n / 2]) / 2.0,
    }
}

/// One run's metrics: name → (value, better, unit).
pub type RunMetrics = BTreeMap<String, (f64, Better, String)>;

pub fn summarize(runs: &[RunMetrics]) -> BTreeMap<String, MetricSummary> {
    let mut names: Vec<&String> = runs.iter().flat_map(BTreeMap::keys).collect();
    names.sort();
    names.dedup();
    let mut out = BTreeMap::new();
    for n in names {
        let vals: Vec<f64> = runs
            .iter()
            .filter_map(|r| r.get(n).map(|x| x.0))
            .filter(|x| x.is_finite())
            .collect();
        let Some((_, better, unit)) = runs.iter().find_map(|r| r.get(n)) else {
            continue;
        };
        if vals.is_empty() {
            continue;
        }
        let mut sorted = vals.clone();
        let med = median(&mut sorted);
        let min = sorted.first().copied().unwrap_or(f64::NAN);
        let max = sorted.last().copied().unwrap_or(f64::NAN);
        let spread_pct = if med.abs() > 1e-12 {
            (max - min) / med.abs() * 100.0
        } else {
            0.0
        };
        out.insert(
            n.clone(),
            MetricSummary {
                better: *better,
                unit: unit.clone(),
                median: med,
                min,
                max,
                spread_pct,
                values: vals,
            },
        );
    }
    out
}

fn fmt(v: f64) -> String {
    if !v.is_finite() {
        return "-".into();
    }
    let a = v.abs();
    if a >= 100.0 {
        format!("{v:.0}")
    } else if a >= 10.0 {
        format!("{v:.1}")
    } else {
        format!("{v:.2}")
    }
}

/// The smallest change [`compare`] could call against another summary as noisy as `m`, in
/// percent of its median: its own band, and, since the ranges must not overlap, at least its
/// spread. `None` for a median of zero (any value above its maximum counts) and for fewer than
/// [`MIN_RUNS`] values (nothing counts).
pub fn detectable_pct(m: &MetricSummary) -> Option<f64> {
    if m.values.len() < MIN_RUNS || m.median.abs() <= 1e-12 {
        return None;
    }
    Some(MIN_NOISE_PCT.max(m.spread_pct))
}

/// The summary as a Markdown table.
pub fn markdown_table(s: &BTreeMap<String, MetricSummary>) -> String {
    let mut o = String::from(
        "| metric | unit | median | min | max | spread | detectable |\n|---|---|---:|---:|---:|---:|---:|\n",
    );
    for (k, m) in s {
        let det = match detectable_pct(m) {
            Some(d) => format!("±{d:.0}%"),
            None if m.values.len() < MIN_RUNS => format!("needs {MIN_RUNS} runs"),
            None => format!("> {}", fmt(m.max)),
        };
        o.push_str(&format!(
            "| {k} | {} | {} | {} | {} | {:.0}% | {det} |\n",
            m.unit,
            fmt(m.median),
            fmt(m.min),
            fmt(m.max),
            m.spread_pct
        ));
    }
    o
}

/// The chance that `a` and `b` runs of one build come out with ranges that don't overlap (all
/// of one side above all of the other), as a fraction: 2 / C(a + b, a).
pub fn chance_separation(a: usize, b: usize) -> f64 {
    if a == 0 || b == 0 {
        return 1.0;
    }
    // C(a + b, a) as a product of ratios, exact enough for these sizes.
    let mut c = 1.0;
    for i in 1..=a {
        c = c * to_f64(b + i) / to_f64(i);
    }
    (2.0 / c).min(1.0)
}

/// The verdict on one metric between two summaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Regression,
    Improvement,
    Noise,
    Info,
    /// Fewer than [`MIN_RUNS`] values on a side.
    TooFewRuns,
}

/// The verdict, the change in percent of the base median (infinite from a base of zero) and
/// the noise band.
pub fn verdict(base: &MetricSummary, new: &MetricSummary) -> (Verdict, f64, f64) {
    let zero_base = base.median.abs() <= 1e-12;
    let delta_pct = if !zero_base {
        (new.median - base.median) / base.median.abs() * 100.0
    } else if new.median.abs() <= 1e-12 {
        0.0
    } else {
        f64::INFINITY.copysign(new.median)
    };
    let band = MIN_NOISE_PCT.max(base.spread_pct).max(new.spread_pct);
    if base.better == Better::Info {
        return (Verdict::Info, delta_pct, band);
    }
    if base.values.len() < MIN_RUNS || new.values.len() < MIN_RUNS {
        return (Verdict::TooFewRuns, delta_pct, band);
    }
    let overlap = new.min <= base.max && base.min <= new.max;
    // From zero, a relative band means nothing: separated ranges alone decide.
    if overlap || (!zero_base && delta_pct.abs() <= band) || delta_pct.abs() <= 1e-12 {
        return (Verdict::Noise, delta_pct, band);
    }
    let worse = match base.better {
        Better::Lower => delta_pct > 0.0,
        _ => delta_pct < 0.0,
    };
    (
        if worse {
            Verdict::Regression
        } else {
            Verdict::Improvement
        },
        delta_pct,
        band,
    )
}

/// A Markdown comparison of two summaries' metrics (those present in both).
pub fn compare(base: &BTreeMap<String, MetricSummary>, new: &BTreeMap<String, MetricSummary>) -> String {
    let mut rows = Vec::new();
    let (mut reg, mut imp, mut few, mut judged) = (0, 0, 0, 0usize);
    let mut min_runs = usize::MAX;
    for (k, b) in base {
        let Some(n) = new.get(k) else { continue };
        let (v, d, band) = verdict(b, n);
        let label = match v {
            Verdict::Regression => {
                reg += 1;
                "**regression**"
            }
            Verdict::Improvement => {
                imp += 1;
                "improvement"
            }
            Verdict::Noise => "within noise",
            Verdict::Info => "info",
            Verdict::TooFewRuns => {
                few += 1;
                "too few runs"
            }
        };
        if v != Verdict::Info {
            judged += 1;
            min_runs = min_runs.min(b.values.len()).min(n.values.len());
        }
        let delta = if d.is_finite() {
            format!("{d:+.1}%")
        } else {
            "from 0".to_string()
        };
        rows.push(format!(
            "| {k} | {} | {} [{}–{}] | {} [{}–{}] | {delta} | ±{:.0}% | {label} |",
            b.unit,
            fmt(b.median),
            fmt(b.min),
            fmt(b.max),
            fmt(n.median),
            fmt(n.min),
            fmt(n.max),
            band
        ));
    }
    let mut o = format!("{reg} regression(s), {imp} improvement(s) beyond noise.\n\n");
    if few > 0 {
        o.push_str(&format!(
            "{few} metric(s) have fewer than {MIN_RUNS} runs on a side: nothing is called for them.\n\n"
        ));
    }
    if judged > 0 && min_runs < usize::MAX {
        let p = chance_separation(min_runs, min_runs);
        o.push_str(&format!(
            "With {min_runs} runs a side, two sets of runs of one build separate completely by chance with \
             probability {:.1}% per metric: up to {:.1} of the {judged} metrics compared, before the noise \
             band filters them. Treat a lone call as a candidate and rerun with more repeats (5 a side: {:.1}%).\n\n",
            p * 100.0,
            p * to_f64(judged),
            chance_separation(5, 5) * 100.0
        ));
    }
    o.push_str("| metric | unit | base median [range] | new median [range] | Δ | noise band | verdict |\n");
    o.push_str("|---|---|---:|---:|---:|---:|---|\n");
    for r in rows {
        o.push_str(&r);
        o.push('\n');
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(better: Better, values: &[f64]) -> MetricSummary {
        let r: Vec<RunMetrics> = values
            .iter()
            .map(|v| {
                [("x".to_string(), (*v, better, "ms".to_string()))]
                    .into_iter()
                    .collect()
            })
            .collect();
        summarize(&r).remove("x").unwrap()
    }

    #[test]
    fn percentiles_are_nearest_rank() {
        let v: Vec<u32> = (1..=100).collect();
        assert_eq!(pct(&v, 50.0), 50);
        assert_eq!(pct(&v, 99.0), 99);
        assert_eq!(pct(&v, 99.9), 100);
        assert_eq!(pct(&[], 50.0), 0);
    }

    #[test]
    fn timeouts_count_at_the_timeout() {
        let mk = |latency_us, outcome| Sample {
            at_ms: 0,
            latency_us,
            lag_us: 0,
            kind: Kind::Popular,
            outcome,
        };
        let mut v: Vec<Sample> = (0..90).map(|_| mk(100, Outcome::NoError)).collect();
        v.extend((0..10).map(|_| mk(u32::MAX, Outcome::Timeout)));
        let l = latency(v.iter());
        assert_eq!((l.answered, l.timeouts), (90, 10));
        assert_eq!(l.p50_us, 100);
        // 10% lost: p99 is the timeout, not the answered queries' 100 µs.
        assert_eq!(l.p99_us, 2_000_000);
        assert_eq!(l.max_us, 2_000_000);
    }

    #[test]
    fn a_zero_base_can_regress() {
        let base = m(Better::Lower, &[0.0, 0.0, 0.0]);
        assert_eq!(
            verdict(&base, &m(Better::Lower, &[40.0, 55.0, 61.0])).0,
            Verdict::Regression
        );
        assert_eq!(
            verdict(&base, &m(Better::Lower, &[0.0, 0.0, 0.0])).0,
            Verdict::Noise
        );
        // One clean run on the new side overlaps the base: not called.
        assert_eq!(
            verdict(&base, &m(Better::Lower, &[0.0, 5.0, 9.0])).0,
            Verdict::Noise
        );
        let (v, d, _) = verdict(&m(Better::Lower, &[10.0, 11.0, 10.5]), &base);
        assert_eq!(v, Verdict::Improvement);
        assert!((d + 100.0).abs() < 1e-9);
    }

    #[test]
    fn fewer_than_three_runs_call_nothing() {
        let base = m(Better::Lower, &[100.0, 101.0]);
        assert_eq!(
            verdict(&base, &m(Better::Lower, &[300.0, 310.0, 305.0])).0,
            Verdict::TooFewRuns
        );
        assert_eq!(detectable_pct(&base), None);
        let d = detectable_pct(&m(Better::Lower, &[100.0, 110.0, 105.0])).unwrap();
        assert!((d - 1000.0 / 105.0).abs() < 1e-9, "{d}");
    }

    #[test]
    fn chance_separation_matches_the_counts() {
        assert!((chance_separation(3, 3) - 0.1).abs() < 1e-12);
        assert!((chance_separation(5, 5) - 2.0 / 252.0).abs() < 1e-12);
        assert!((chance_separation(1, 1) - 1.0).abs() < 1e-12);
    }

    #[test]
    fn only_separated_differences_beyond_the_spread_count() {
        let base = m(Better::Lower, &[100.0, 102.0, 98.0]);
        assert_eq!(
            verdict(&base, &m(Better::Lower, &[101.0, 103.0, 99.0])).0,
            Verdict::Noise
        );
        assert_eq!(
            verdict(&base, &m(Better::Lower, &[130.0, 128.0, 131.0])).0,
            Verdict::Regression
        );
        assert_eq!(
            verdict(&base, &m(Better::Lower, &[70.0, 72.0, 71.0])).0,
            Verdict::Improvement
        );
        // A wide spread on either side widens the band.
        let noisy = m(Better::Lower, &[100.0, 160.0, 120.0]);
        assert_eq!(verdict(&base, &noisy).0, Verdict::Noise);
        let tput = m(Better::Higher, &[1000.0, 990.0, 1010.0]);
        assert_eq!(
            verdict(&tput, &m(Better::Higher, &[800.0, 810.0, 790.0])).0,
            Verdict::Regression
        );
    }
}
