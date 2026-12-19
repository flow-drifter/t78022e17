//! The `User-Agent` Picket's clients send to outside servers by default: desktop Chrome's own
//! (reduced form, Windows), so a server treats Picket as it treats a browser. A request that sets
//! its own `User-Agent` (a feed's configured headers) sends that instead.
//!
//! The Chrome major version it names is one value per process: [`CHROME_MAJOR`] until core
//! learns the current stable release (`picket-core`'s `chrome` module), or an edge gets core's
//! value in its config.

use std::sync::atomic::{AtomicU16, Ordering};

/// The Chrome major version this build names until a newer one is known, and the lowest one
/// [`set_chrome_major`] accepts.
pub const CHROME_MAJOR: u16 = 159;

/// How many majors above [`CHROME_MAJOR`] [`set_chrome_major`] accepts: years of Chrome
/// releases, so an old build keeps up, while a nonsense answer is still refused.
pub const MAX_MAJORS_AHEAD: u16 = 100;

static CURRENT: AtomicU16 = AtomicU16::new(CHROME_MAJOR);

/// The Chrome major version the `User-Agent` names now.
pub fn chrome_major() -> u16 {
    CURRENT.load(Ordering::Relaxed)
}

/// Names `major` from now on, if it is within [`CHROME_MAJOR`] and [`MAX_MAJORS_AHEAD`] above
/// it; otherwise keeps the current one. True if `major` was taken.
pub fn set_chrome_major(major: u16) -> bool {
    if !(CHROME_MAJOR..=CHROME_MAJOR.saturating_add(MAX_MAJORS_AHEAD)).contains(&major) {
        return false;
    }
    CURRENT.store(major, Ordering::Relaxed);
    true
}

/// The `User-Agent` for Chrome `major`.
pub fn chrome_user_agent(major: u16) -> String {
    format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
         Chrome/{major}.0.0.0 Safari/537.36"
    )
}

/// The `User-Agent` to send now, for a request that sets none.
pub fn user_agent() -> http::HeaderValue {
    // Only ASCII digits vary, so the value is always a valid header.
    http::HeaderValue::try_from(chrome_user_agent(chrome_major()))
        .unwrap_or_else(|_| http::HeaderValue::from_static("Mozilla/5.0"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_major_within_bounds_is_taken_and_names_the_user_agent() {
        assert_eq!(
            user_agent(),
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/159.0.0.0 Safari/537.36"
        );
        assert!(!set_chrome_major(CHROME_MAJOR - 1), "older than the build");
        assert!(
            !set_chrome_major(CHROME_MAJOR + MAX_MAJORS_AHEAD + 1),
            "too far ahead"
        );
        assert!(!set_chrome_major(0));
        assert_eq!(chrome_major(), CHROME_MAJOR);
        assert!(set_chrome_major(CHROME_MAJOR + 3));
        assert_eq!(chrome_major(), CHROME_MAJOR + 3);
        assert!(
            user_agent()
                .to_str()
                .unwrap()
                .contains(&format!("Chrome/{}.0.0.0 ", CHROME_MAJOR + 3))
        );
        assert!(set_chrome_major(CHROME_MAJOR), "back down to the build's own");
        assert_eq!(chrome_major(), CHROME_MAJOR);
    }
}
