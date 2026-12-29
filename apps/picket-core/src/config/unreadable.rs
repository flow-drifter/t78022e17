//! What of the stored configuration this release can't read.
//!
//! Loading replaces a stored value it can't read with the default, so that one bad row doesn't stop core.
//! After an upgrade that would change what an edge does without a word: an enum value that has another name
//! now, or a field of another type, needs an upgrade step (`db::upgrade`). So the first start of another
//! release, and the restore of another one's backup, [`collect`] these values and refuse to go on.

use std::cell::RefCell;

struct Noted {
    what: String,
    /// The object it belongs to, once that is known.
    of: Option<String>,
}

thread_local! {
    static NOTED: RefCell<Option<Vec<Noted>>> = const { RefCell::new(None) };
}

/// Most values named.
const MOST: usize = 10;

/// Runs `load` and returns what [`note`] was told meanwhile on this thread. Names only, never values:
/// they can hold a credential.
pub fn collect<T>(load: impl FnOnce() -> T) -> (T, Vec<String>) {
    NOTED.set(Some(Vec::new()));
    let r = load();
    let mut names = Vec::new();
    for n in NOTED.take().unwrap_or_default() {
        let name =
            n.of.map_or_else(|| n.what.clone(), |of| format!("{} of {of}", n.what));
        if !names.contains(&name) {
            names.push(name);
        }
    }
    (r, names)
}

/// A stored value that `what` names was replaced by its default.
pub(crate) fn note(what: &str) {
    NOTED.with_borrow_mut(|noted| {
        if let Some(noted) = noted
            && noted.len() < MOST
        {
            noted.push(Noted {
                what: what.to_owned(),
                of: None,
            });
        }
    });
}

/// What was noted since the last call belongs to this object, whose row was read.
pub(crate) fn of(kind: &str, id: &str) {
    NOTED.with_borrow_mut(|noted| {
        for n in noted.iter_mut().flatten().rev().take_while(|n| n.of.is_none()) {
            n.of = Some(format!("{kind} {id}"));
        }
    });
}

/// `resolved` for a stored intent: one that names a field this release doesn't have, or has another type
/// in it, runs with its last definition instead, where that field is missing too.
pub(crate) fn intent<T>(resolved: Result<T, String>) -> Result<T, String> {
    resolved.inspect_err(|_| note("settings"))
}
