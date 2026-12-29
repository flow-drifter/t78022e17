//! The versions that a build of Picket can have, and their order: those of SemVer 2.0.0, without
//! build metadata.
//!
//! A version becomes a file name, a part of a URL, a Debian version and a field of a signed
//! manifest. Every program checks it here, before any such use.

use std::cmp::Ordering;

/// The longest version, in bytes.
pub const MAX_LEN: usize = 64;

fn is_numeric(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())
}

/// The three numbers of a plain `X.Y.Z`. UniFi's versions are read with this too.
pub fn three_numbers(v: &str) -> Option<[u64; 3]> {
    let mut parts = v.split('.');
    let mut out = [0; 3];
    for slot in &mut out {
        *slot = parts.next().filter(|p| is_numeric(p))?.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// `X.Y.Z` and the pre-release part, if there is one.
fn parse(v: &str) -> Option<([u64; 3], Option<&str>)> {
    let (release, pre) = match v.split_once('-') {
        Some((release, pre)) => (release, Some(pre)),
        None => (v, None),
    };
    let leading_zero = |id: &str| id.len() > 1 && id.starts_with('0') && is_numeric(id);
    let identifier = |id: &str| {
        !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !leading_zero(id)
    };
    let valid = v.len() <= MAX_LEN
        && !release.split('.').any(leading_zero)
        && pre.is_none_or(|pre| pre.split('.').all(identifier));
    Some((three_numbers(release).filter(|_| valid)?, pre))
}

/// True for `X.Y.Z` and `X.Y.Z-<pre-release>`.
pub fn is_release_version(v: &str) -> bool {
    parse(v).is_some()
}

/// The `X.Y.Z` that a version is, or is a pre-release of.
pub fn release_numbers(v: &str) -> Option<[u64; 3]> {
    parse(v).map(|(release, _)| release)
}

/// Compares two versions as SemVer does; `None` if either is malformed. Only a version and itself
/// are equal.
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    // A numeric identifier is below any other. Without leading zeros the longer number is the larger one.
    let key = |id| (!is_numeric(id), if is_numeric(id) { id.len() } else { 0 }, id);
    let ((a, pre_a), (b, pre_b)) = (parse(a)?, parse(b)?);
    Some(a.cmp(&b).then_with(|| match (pre_a, pre_b) {
        (Some(a), Some(b)) => a.split('.').map(key).cmp(b.split('.').map(key)),
        _ => pre_a.is_none().cmp(&pre_b.is_none()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `versions.json`, which the tests of the scripts read as well.
    fn table(key: &str) -> Vec<String> {
        let table: serde_json::Value = serde_json::from_str(include_str!("../versions.json")).unwrap();
        let list = table[key].as_array().unwrap();
        assert!(!list.is_empty());
        list.iter().map(|v| v.as_str().unwrap().to_owned()).collect()
    }

    #[test]
    fn versions_are_in_semver_order() {
        let versions = table("ascending");
        for (i, a) in versions.iter().enumerate() {
            assert!(is_release_version(a), "{a:?}");
            for (j, b) in versions.iter().enumerate() {
                assert_eq!(compare_versions(a, b), Some(i.cmp(&j)), "{a:?} and {b:?}");
            }
        }
    }

    #[test]
    fn malformed_versions_are_refused() {
        for v in table("malformed") {
            assert!(!is_release_version(&v), "{v:?}");
            assert_eq!(release_numbers(&v), None, "{v:?}");
            assert_eq!(compare_versions(&v, "1.0.2"), None, "{v:?}");
            assert_eq!(compare_versions("1.0.2", &v), None, "{v:?}");
        }
    }

    #[test]
    fn a_version_has_at_most_64_bytes() {
        let longest = format!("1.0.2-{}", "9".repeat(MAX_LEN - 6));
        assert!(is_release_version(&longest));
        assert!(!is_release_version(&format!("{longest}9")));
        let max = u64::MAX;
        assert!(is_release_version(&format!("{max}.{max}.{max}")));
    }

    #[test]
    fn a_pre_release_belongs_to_its_release() {
        for v in ["1.0.2", "1.0.2-build.3", "1.0.2-9.9.9"] {
            assert_eq!(release_numbers(v), Some([1, 0, 2]), "{v}");
        }
        assert_eq!(three_numbers("1.0.2"), Some([1, 0, 2]));
        assert_eq!(three_numbers("1.0.2-build.3"), None);
    }
}
