//! `/metrics` read with a strict Prometheus text exposition parser (format 0.0.4).
//!
//! Parses typed counters, gauges, untyped metrics, and histograms (with cumulative `_bucket`
//! counts up to `+Inf`, `_sum`, and `_count`) and unescapes label values. Refuses what Prometheus
//! itself rejects: metric and label names outside `[a-zA-Z_:][a-zA-Z0-9_:]*` /
//! `[a-zA-Z_][a-zA-Z0-9_]*` (or reserved `__*`), duplicate samples, duplicate families, duplicate
//! labels on a sample, malformed escapes or numbers, and non-cumulative or malformed histograms.

use std::collections::{BTreeMap, BTreeSet};

pub type LabelSet = BTreeMap<String, String>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricType {
    Counter,
    Gauge,
    Histogram,
    Summary,
    Untyped,
}

#[derive(Clone, Debug, PartialEq)]
pub enum MetricValue {
    Counter(f64),
    Gauge(f64),
    Untyped(f64),
    Histogram(Hist),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Metric {
    pub labels: LabelSet,
    pub value: MetricValue,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MetricFamily {
    pub name: String,
    pub r#type: MetricType,
    pub metric: Vec<Metric>,
}

/// A parsed export, by family name.
pub struct Scrape {
    pub families: BTreeMap<String, MetricFamily>,
}

/// A histogram's samples for one label set.
#[derive(Clone, Debug, PartialEq)]
pub struct Hist {
    /// `(le, cumulative count)`, ending with `+Inf`.
    pub buckets: Vec<(f64, u64)>,
    pub sum: f64,
    pub count: u64,
}

fn is_metric_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_' || f == ':')
        && c.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == ':')
}

fn is_label_name(s: &str) -> bool {
    let mut c = s.chars();
    !s.starts_with("__")
        && c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && c.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

/// A metric's labels (a histogram's without `le`).
pub fn labels(m: &Metric) -> LabelSet {
    m.labels.clone()
}

fn parse_float(s: &str) -> f64 {
    match s {
        "+Inf" | "Inf" => f64::INFINITY,
        "-Inf" => f64::NEG_INFINITY,
        "NaN" => f64::NAN,
        _ => s
            .parse::<f64>()
            .unwrap_or_else(|e| panic!("invalid Prometheus float {s:?}: {e}")),
    }
}

fn parse_u64_count(s: &str, line: &str) -> u64 {
    if let Ok(n) = s.parse::<u64>() {
        return n;
    }
    let v = parse_float(s);
    assert!(
        v.is_finite() && v >= 0.0 && v.fract() == 0.0 && v <= u64::MAX as f64,
        "histogram counts must be non-negative integers: {line}"
    );
    v as u64
}

fn parse_labels(raw: &str, line: &str) -> LabelSet {
    let mut out = LabelSet::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let skip_ws = |i: &mut usize| {
        while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t') {
            *i += 1;
        }
    };
    skip_ws(&mut i);
    while i < bytes.len() {
        let key_start = i;
        while i < bytes.len() && !matches!(bytes[i], b'=' | b' ' | b'\t') {
            i += 1;
        }
        let key = &raw[key_start..i];
        assert!(is_label_name(key), "label name {key:?} in {line}");
        skip_ws(&mut i);
        assert!(i < bytes.len() && bytes[i] == b'=', "expected '=' in {line}");
        i += 1;
        skip_ws(&mut i);
        assert!(i < bytes.len() && bytes[i] == b'"', "expected '\"' in {line}");
        i += 1;
        let mut val = String::new();
        let mut closed = false;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => {
                    i += 1;
                    assert!(i < bytes.len(), "dangling escape in {line}");
                    match bytes[i] {
                        b'\\' => val.push('\\'),
                        b'"' => val.push('"'),
                        b'n' => val.push('\n'),
                        other => panic!("invalid label escape \\{} in {line}", other as char),
                    }
                    i += 1;
                }
                b'"' => {
                    i += 1;
                    closed = true;
                    break;
                }
                b'\n' => panic!("unescaped newline in label value: {line}"),
                _ => {
                    let ch = raw[i..].chars().next().expect("valid UTF-8");
                    val.push(ch);
                    i += ch.len_utf8();
                }
            }
        }
        assert!(closed, "unterminated label value in {line}");
        assert!(
            out.insert(key.to_string(), val).is_none(),
            "label {key:?} twice in {line}"
        );
        skip_ws(&mut i);
        if i < bytes.len() {
            assert!(bytes[i] == b',', "expected ',' in {line}");
            i += 1;
            skip_ws(&mut i);
        }
    }
    out
}

fn parse_sample_line(line: &str) -> (String, LabelSet, &str) {
    let trimmed = line.trim();
    let name_end = trimmed
        .find(['{', ' ', '\t'])
        .unwrap_or_else(|| panic!("missing sample value: {line}"));
    let name = &trimmed[..name_end];
    assert!(is_metric_name(name), "metric name {name:?}");
    let rest = &trimmed[name_end..];
    let (label_set, after_labels) = if let Some(after_open) = rest.strip_prefix('{') {
        let mut in_quote = false;
        let mut escaped = false;
        let mut close = None;
        for (idx, b) in after_open.bytes().enumerate() {
            if escaped {
                escaped = false;
            } else if in_quote {
                if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_quote = false;
                }
            } else if b == b'"' {
                in_quote = true;
            } else if b == b'}' {
                close = Some(idx);
                break;
            }
        }
        let close = close.unwrap_or_else(|| panic!("unclosed '{{' in {line}"));
        let parsed = parse_labels(&after_open[..close], line);
        (parsed, &after_open[close + 1..])
    } else {
        (LabelSet::new(), rest)
    };
    assert!(
        after_labels.starts_with(' ') || after_labels.starts_with('\t'),
        "missing whitespace before value in {line}"
    );
    let mut parts = after_labels.split_whitespace();
    let value_str = parts.next().unwrap_or_else(|| panic!("missing value in {line}"));
    if let Some(ts) = parts.next() {
        ts.parse::<i64>()
            .unwrap_or_else(|e| panic!("invalid timestamp {ts:?} in {line}: {e}"));
    }
    assert!(parts.next().is_none(), "trailing tokens in {line}");
    (name.to_string(), label_set, value_str)
}

#[derive(Default)]
struct HistBuilder {
    buckets: Vec<(f64, u64)>,
    sum: Option<f64>,
    count: Option<u64>,
}

enum FamilyBuilder {
    Scalar {
        kind: MetricType,
        metrics: Vec<Metric>,
        seen: BTreeSet<LabelSet>,
    },
    Histogram {
        series: BTreeMap<LabelSet, HistBuilder>,
    },
}

impl FamilyBuilder {
    fn new(kind: MetricType) -> Self {
        match kind {
            MetricType::Histogram => Self::Histogram {
                series: BTreeMap::new(),
            },
            _ => Self::Scalar {
                kind,
                metrics: Vec::new(),
                seen: BTreeSet::new(),
            },
        }
    }

    fn finish(self, name: String) -> MetricFamily {
        match self {
            Self::Scalar { kind, metrics, .. } => {
                assert!(!metrics.is_empty(), "family {name} has no samples");
                MetricFamily {
                    name,
                    r#type: kind,
                    metric: metrics,
                }
            }
            Self::Histogram { series } => {
                assert!(!series.is_empty(), "family {name} has no samples");
                let mut metrics = Vec::with_capacity(series.len());
                for (labels, hb) in series {
                    let sum = hb.sum.unwrap_or_else(|| panic!("{name}: missing _sum"));
                    let count = hb.count.unwrap_or_else(|| panic!("{name}: missing _count"));
                    assert_eq!(
                        hb.buckets.last().map(|b| b.0),
                        Some(f64::INFINITY),
                        "{name}: histogram must end with +Inf bucket"
                    );
                    assert!(
                        hb.buckets.windows(2).all(|w| w[0].0 < w[1].0 && w[0].1 <= w[1].1),
                        "{name}: buckets must be cumulative in ascending le"
                    );
                    assert_eq!(
                        hb.buckets.last().map(|b| b.1),
                        Some(count),
                        "{name}: +Inf = _count"
                    );
                    metrics.push(Metric {
                        labels,
                        value: MetricValue::Histogram(Hist {
                            buckets: hb.buckets,
                            sum,
                            count,
                        }),
                    });
                }
                MetricFamily {
                    name,
                    r#type: MetricType::Histogram,
                    metric: metrics,
                }
            }
        }
    }
}

fn flush_family(
    current: &mut Option<(String, FamilyBuilder)>,
    families: &mut BTreeMap<String, MetricFamily>,
) {
    if let Some((name, builder)) = current.take() {
        let fam = builder.finish(name.clone());
        assert!(
            families.insert(name.clone(), fam).is_none(),
            "family {name} twice"
        );
    }
}

fn parse_metric_type(kind_str: &str, line: &str) -> MetricType {
    match kind_str {
        "counter" => MetricType::Counter,
        "gauge" => MetricType::Gauge,
        "histogram" => MetricType::Histogram,
        "summary" => MetricType::Summary,
        "untyped" => MetricType::Untyped,
        other => panic!("unknown TYPE {other:?}: {line}"),
    }
}

fn handle_comment_line(
    line: &str,
    comment: &str,
    current: &mut Option<(String, FamilyBuilder)>,
    families: &mut BTreeMap<String, MetricFamily>,
    pending_help: &mut Option<String>,
) {
    let comment = comment.trim_start();
    if let Some(rest) = comment.strip_prefix("HELP")
        && rest.starts_with([' ', '\t'])
    {
        let name = rest
            .split_whitespace()
            .next()
            .unwrap_or_else(|| panic!("missing HELP metric name: {line}"));
        assert!(is_metric_name(name), "metric name {name:?}");
        if current.as_ref().is_some_and(|(cur, _)| cur != name) {
            flush_family(current, families);
        }
        assert!(!families.contains_key(name), "family {name} twice");
        *pending_help = Some(name.to_string());
    } else if let Some(rest) = comment.strip_prefix("TYPE")
        && rest.starts_with([' ', '\t'])
    {
        let mut parts = rest.split_whitespace();
        let name = parts
            .next()
            .unwrap_or_else(|| panic!("missing TYPE metric name: {line}"));
        let kind_str = parts
            .next()
            .unwrap_or_else(|| panic!("missing TYPE kind: {line}"));
        assert!(parts.next().is_none(), "trailing tokens in TYPE: {line}");
        assert!(is_metric_name(name), "metric name {name:?}");
        let kind = parse_metric_type(kind_str, line);
        if current.as_ref().is_some_and(|(cur, _)| cur != name) {
            flush_family(current, families);
        }
        assert!(
            !families.contains_key(name) && current.is_none(),
            "family {name} twice"
        );
        if let Some(h) = pending_help.take() {
            assert_eq!(h, name, "HELP for {h} followed by TYPE for {name}");
        }
        *current = Some((name.to_string(), FamilyBuilder::new(kind)));
    }
}

fn record_sample(
    fam_name: &str,
    builder: &mut FamilyBuilder,
    sample_name: &str,
    mut label_set: LabelSet,
    value_str: &str,
    line: &str,
) {
    match builder {
        FamilyBuilder::Scalar { kind, metrics, seen } => {
            assert!(seen.insert(label_set.clone()), "{fam_name}: one label set twice");
            let v = parse_float(value_str);
            let value = match *kind {
                MetricType::Counter => MetricValue::Counter(v),
                MetricType::Gauge => MetricValue::Gauge(v),
                _ => MetricValue::Untyped(v),
            };
            metrics.push(Metric {
                labels: label_set,
                value,
            });
        }
        FamilyBuilder::Histogram { series } => {
            let suffix = sample_name
                .strip_prefix(fam_name)
                .expect("histogram sample matches family");
            match suffix {
                "_bucket" => {
                    let le_str = label_set
                        .remove("le")
                        .unwrap_or_else(|| panic!("{fam_name}: _bucket missing le: {line}"));
                    let le = parse_float(&le_str);
                    assert!(!le.is_nan(), "{fam_name}: NaN le: {line}");
                    let count = parse_u64_count(value_str, line);
                    series.entry(label_set).or_default().buckets.push((le, count));
                }
                "_sum" => {
                    let hb = series.entry(label_set).or_default();
                    assert!(
                        hb.sum.replace(parse_float(value_str)).is_none(),
                        "{fam_name}: duplicate _sum"
                    );
                }
                "_count" => {
                    let hb = series.entry(label_set).or_default();
                    let c = parse_u64_count(value_str, line);
                    assert!(hb.count.replace(c).is_none(), "{fam_name}: duplicate _count");
                }
                other => panic!("unexpected histogram suffix {other:?}: {line}"),
            }
        }
    }
}

/// Parses an export body; panics on anything Prometheus wouldn't read (module docs).
pub fn parse(text: &str) -> Scrape {
    let mut seen_samples: BTreeSet<(String, LabelSet)> = BTreeSet::new();
    let mut families: BTreeMap<String, MetricFamily> = BTreeMap::new();
    let mut current: Option<(String, FamilyBuilder)> = None;
    let mut pending_help: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            handle_comment_line(line, comment, &mut current, &mut families, &mut pending_help);
            continue;
        }

        let (sample_name, label_set, value_str) = parse_sample_line(line);
        assert!(
            seen_samples.insert((sample_name.clone(), label_set.clone())),
            "a sample twice: {line}"
        );

        let belongs = match &current {
            Some((fam, FamilyBuilder::Histogram { .. })) => sample_name
                .strip_prefix(fam.as_str())
                .is_some_and(|s| matches!(s, "_bucket" | "_sum" | "_count")),
            Some((fam, FamilyBuilder::Scalar { .. })) => fam == &sample_name,
            None => false,
        };
        if !belongs {
            flush_family(&mut current, &mut families);
            if let Some(h) = pending_help.take() {
                assert_eq!(h, sample_name, "HELP for {h} followed by sample {sample_name}");
            }
            assert!(!families.contains_key(&sample_name), "family {sample_name} twice");
            current = Some((sample_name.clone(), FamilyBuilder::new(MetricType::Untyped)));
        }

        let (fam_name, builder) = current.as_mut().expect("current family set");
        record_sample(fam_name, builder, &sample_name, label_set, value_str, line);
    }
    flush_family(&mut current, &mut families);
    assert!(pending_help.is_none(), "dangling HELP without samples");
    Scrape { families }
}

impl Scrape {
    pub fn family(&self, name: &str) -> &MetricFamily {
        self.families.get(name).unwrap_or_else(|| {
            panic!(
                "no family {name}; families: {:?}",
                self.families.keys().collect::<Vec<_>>()
            )
        })
    }

    fn metric(&self, name: &str, want: &[(&str, &str)]) -> Option<&Metric> {
        let want: LabelSet = want.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        self.families.get(name)?.metric.iter().find(|m| m.labels == want)
    }

    /// The value of counter or gauge `name` with exactly these labels.
    pub fn value(&self, name: &str, want: &[(&str, &str)]) -> Option<f64> {
        match &self.metric(name, want)?.value {
            MetricValue::Counter(v) | MetricValue::Gauge(v) | MetricValue::Untyped(v) => Some(*v),
            MetricValue::Histogram(_) => None,
        }
    }

    /// The histogram `name` with exactly these labels (`le` aside).
    pub fn histogram(&self, name: &str, want: &[(&str, &str)]) -> Option<Hist> {
        match &self.metric(name, want)?.value {
            MetricValue::Histogram(h) => Some(h.clone()),
            _ => None,
        }
    }

    /// The type of family `name`.
    pub fn kind(&self, name: &str) -> Option<MetricType> {
        self.families.get(name).map(|f| f.r#type)
    }
}
