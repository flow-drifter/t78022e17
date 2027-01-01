//! What of the stored configuration this release can't read.
//!
//! Loading replaces a stored value it can't read with the default, so that one bad row doesn't stop core.
//! After an upgrade that would change what an edge does without a word: an enum value that has another name
//! now, or a field of another type, needs an upgrade step (`db::upgrade`). So the first start of another
//! release, and the restore of another one's backup, [`collect`] these values and refuse to go on.
//! Without one, a record whose stored intent can't be read runs with its last definition, and [`check`] keeps
//! that intent from being shown or written over in part.

use std::cell::RefCell;

use serde_json::Value;

use crate::error::{CoreError, CoreResult};

/// What the API says of `409 intent_unreadable` for a view.
pub(crate) const NO_VIEW: &str = "`intent_unreadable`: the stored settings can't be read, so no view is given; `GET` still serves the definition it runs with.";

/// Refuses to start from a stored intent that isn't an object (it is kept as its text): what the record (`what`)
/// sets isn't known then, so a form, a copy or a read-modify-write would drop it, and its text can hold a
/// credential. A save of a whole record replaces it.
pub(crate) fn check(stored: Option<&Value>, what: &str) -> CoreResult<()> {
    if stored.is_some_and(|intent| !intent.is_object()) {
        return Err(CoreError::ConflictCode(
            "intent_unreadable",
            format!(
                "this {what}'s stored settings can't be read, so what it sets here isn't known; it runs with its last definition until a save sets them again"
            ),
        ));
    }
    Ok(())
}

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
