//! What one edge runs of a configuration at most (#172; decision record 0130).
//!
//! The edge bounds everything it reads from core (README §2: core is untrusted as the edge sees
//! it). Core's validation refuses a configuration past these same bounds, so a saved setting is
//! one the edge runs as written: nothing core accepts is dropped or changed at the edge. The edge
//! still applies them to whatever arrives, and says so in its journal when it has to.
//!
//! Counts are per edge config object: every edge gets every client and profile, its own
//! listeners, and the upstreams of every group those profiles and their forward zones use
//! (`edges::render` in core).

use std::ops::RangeInclusive;

// --- Listeners ----------------------------------------------------------------------------------

/// Listeners one edge runs.
pub const LISTENERS: usize = 64;
/// Addresses a listener's managed name answers with (`ips`).
pub const LISTENER_IPS: usize = 32;
/// Interfaces one listener accepts traffic from.
pub const LISTENER_INTERFACES: usize = 64;
/// `limits.max_connections`.
pub const LISTENER_MAX_CONNECTIONS: RangeInclusive<u32> = 1..=65_535;
/// `limits.idle_timeout_ms`.
pub const LISTENER_IDLE_TIMEOUT_MS: RangeInclusive<u32> = 1_000..=600_000;
/// `limits.udp_payload`.
pub const LISTENER_UDP_PAYLOAD: RangeInclusive<u16> = 512..=4_096;

// --- Clients and profiles -----------------------------------------------------------------------

/// Clients in one config.
pub const CLIENTS: usize = 4_096;
/// A client's MACs, and its address ranges (each list).
pub const CLIENT_SOURCES: usize = 4_096;
/// A client's tags.
pub const CLIENT_TAGS: usize = 64;
/// Profiles in one config (more and the edge refuses the whole config).
pub const PROFILES: usize = 1_024;
/// A profile's `admitted_sources`.
pub const PROFILE_SOURCES: usize = 4_096;
/// Forward zones one profile lists.
pub const PROFILE_FORWARD_ZONES: usize = 256;
/// Lookup providers one profile attaches `before_answer`.
pub const PROFILE_SYNC_ATTACHMENTS: usize = 32;
/// `ttl.max`, and `cache.stale_max_s`: a week.
pub const TTL_MAX_S: u32 = 7 * 86_400;
/// The longest `temporary_allows.max_duration`, 24 days: the whole days within the longest timeout a
/// firewall entry can hold ([`crate::helper::MAX_TIMEOUT_S`], about 24.8 days), so an IP allow
/// never outlives its entry.
pub const BYPASS_MAX_DURATION_S: u64 = 24 * 86_400;
const _: () = assert!(BYPASS_MAX_DURATION_S <= crate::helper::MAX_TIMEOUT_S as u64);

// --- Upstreams ----------------------------------------------------------------------------------

/// Upstreams in one config.
pub const UPSTREAMS: usize = 64;
/// Upstreams in one group.
pub const GROUP_UPSTREAMS: usize = 16;
/// Members of routed upstream groups an edge runs, each its own actor with its route's own
/// connections, breaker and counters (#66, `<upstream>@<group>` in heartbeats).
pub const ROUTED_MEMBERS: usize = 256;

// --- Edge settings ------------------------------------------------------------------------------

/// `cache.size_mib`.
pub const CACHE_SIZE_MIB: RangeInclusive<u32> = 1..=1_024;
/// `cache.stale_ttl_s`.
pub const CACHE_STALE_TTL_S: RangeInclusive<u32> = 1..=3_600;
/// `cache.prefetch_min_hits`.
pub const CACHE_PREFETCH_MIN_HITS: RangeInclusive<u32> = 1..=1_000_000;
/// `limits.client_qps`.
pub const CLIENT_QPS: RangeInclusive<u32> = 1..=100_000;
/// `limits.client_inflight`.
pub const CLIENT_INFLIGHT: RangeInclusive<u32> = 1..=4_096;
/// Firewall interfaces, and a UniFi redirect's interfaces (the helper refuses more).
pub const FIREWALL_INTERFACES: usize = 64;
/// Address ranges in each of the firewall's lists (`always_reachable`, `exempt_sources`).
pub const FIREWALL_NETS: usize = 4_096;
/// Certificates one trust store holds (an upstream's or a lookup provider's `trust_store`).
pub const TRUST_STORE_CERTS: usize = 256;
/// The largest trust store, as PEM text.
pub const TRUST_STORE_BYTES: usize = 64 * 1024;

// --- Query logs ---------------------------------------------------------------------------------

/// `logging.retention_h`: core renders the query-log retention, at most 366 days, rounded up to
/// whole hours. 0 would drop every record at once; a huge value would overflow the age arithmetic.
pub const LOG_RETENTION_H: RangeInclusive<u32> = 1..=366 * 24;
/// `logging.spool_after_s`. 0 would abandon every memory-mode POST at its first poll, however
/// healthy core is, so every batch would be fsynced to the spool and posted twice (edge.md §11;
/// hard rule 8: eMMC writes).
pub const LOG_SPOOL_AFTER_S: RangeInclusive<u32> = 1..=3_600;
/// `logging.spool_max_mib` and `logging.ssd_spool_max_mib`: 1 MiB to 1 TiB. Each location also
/// always leaves its filesystem's free-space floor, whatever its cap.
pub const LOG_SPOOL_MIB: RangeInclusive<u64> = 1..=(1 << 20);
/// `logging.batch_max`: api.md §5, a batch holds at most 1,000 records.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a const (no TryFrom): MAX_BATCH_RECORDS (1000) fits a u32"
)]
pub const LOG_BATCH_MAX: RangeInclusive<u32> = 1..=(crate::logs::MAX_BATCH_RECORDS as u32);

// --- The whole config object --------------------------------------------------------------------

/// Largest config object (bytes) an edge accepts. A home network's object is far smaller.
pub const CONFIG_BYTES: u64 = 4 << 20;
/// Most JSON values (scalars, arrays and objects, at any depth) in a config object. Bytes alone
/// don't bound memory: parsed, an empty profile costs ~500 B of `EdgeConfig` and a `0` 32 B of
/// JSON tree, so a 4 MiB object of them would take hundreds of MiB (edge-unifi.md §6:
/// `MemoryMax=768M`). This keeps one parse to a few tens of MiB, with ample room for a real
/// network's clients, profiles and upstreams.
pub const CONFIG_VALUES: usize = 65_536;
/// Deepest nesting of arrays and objects in a config object (an `EdgeConfig` needs under 10).
pub const CONFIG_DEPTH: usize = 32;

/// Checks a config object's size and shape before anything is parsed from it: at most
/// [`CONFIG_BYTES`] bytes, [`CONFIG_VALUES`] values and [`CONFIG_DEPTH`] levels of nesting. One
/// pass over the bytes; strings are skipped. On malformed JSON the count is still an upper bound,
/// and the parse rejects it anyway. The edge refuses an object that fails; core doesn't publish
/// one.
pub fn check_object(bytes: &[u8]) -> Result<(), String> {
    check_object_within(bytes, CONFIG_BYTES, CONFIG_VALUES)
}

/// [`check_object`] against lower bounds: core checks a configuration at save time with room
/// left for what only exists when it publishes (requests, secret values).
pub fn check_object_within(bytes: &[u8], max_bytes: u64, max_values: usize) -> Result<(), String> {
    if bytes.len() as u64 > max_bytes {
        return Err(format!("{} bytes, over {max_bytes}", bytes.len()));
    }
    shape_within(bytes, max_values)
}

/// [`check_object`] without the size: the values and nesting.
pub fn check_shape(bytes: &[u8]) -> Result<(), String> {
    shape_within(bytes, CONFIG_VALUES)
}

fn shape_within(bytes: &[u8], max_values: usize) -> Result<(), String> {
    // Values = the root + one per object member (its ':') + one per array element (each ','
    // in an array, plus the first element of a non-empty one).
    let mut values = 1usize;
    let mut stack: Vec<u8> = Vec::new();
    let mut array_opened = false;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        if std::mem::take(&mut array_opened) && b != b']' {
            values += 1;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                if stack.len() >= CONFIG_DEPTH {
                    return Err(format!("nested deeper than {CONFIG_DEPTH} levels"));
                }
                stack.push(b);
                array_opened = b == b'[';
            }
            b'}' | b']' => {
                stack.pop();
            }
            b':' => values += 1,
            b',' if stack.last() == Some(&b'[') => values += 1,
            _ => {}
        }
        if values > max_values {
            return Err(format!("more than {max_values} values"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_object_bound_counts_bytes_values_and_depth() {
        assert!(check_object(b"{}").is_ok());
        assert!(check_object(&vec![b' '; CONFIG_BYTES as usize + 1]).is_err());
        let at = |n: usize| {
            let members: Vec<String> = (1..n).map(|i| format!("\"{i}\":0")).collect();
            format!("{{{}}}", members.join(","))
        };
        assert!(check_shape(at(CONFIG_VALUES).as_bytes()).is_ok());
        assert!(check_shape(at(CONFIG_VALUES + 1).as_bytes()).is_err());
        let deep = format!("{}{}", "[".repeat(CONFIG_DEPTH), "]".repeat(CONFIG_DEPTH));
        assert!(check_shape(deep.as_bytes()).is_ok());
        let deeper = format!("{}{}", "[".repeat(CONFIG_DEPTH + 1), "]".repeat(CONFIG_DEPTH + 1));
        assert!(check_shape(deeper.as_bytes()).is_err());
        assert!(check_object_within(at(100).as_bytes(), CONFIG_BYTES, 100).is_ok());
        assert!(check_object_within(at(101).as_bytes(), CONFIG_BYTES, 100).is_err());
        assert!(check_object_within(b"{}", 1, CONFIG_VALUES).is_err());
    }
}
