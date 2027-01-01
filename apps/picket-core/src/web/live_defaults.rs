//! What the live-defaults routes (`GET …/{id}/resolved` and the draft forms) of every kind share.

use serde_json::Value;

use super::error::{ApiError, ApiResult};
use crate::config::live::View;
use crate::config::{EntityKind, layers, unreadable};

/// The view of a saved object, with the revision a save made from it names (`base_revision`).
/// Refused while its stored intent can't be read (`409 intent_unreadable`).
pub(crate) fn saved(
    kind: EntityKind,
    stored: Option<&Value>,
    revision: Option<[u8; 16]>,
    view: impl FnOnce() -> View,
) -> ApiResult<View> {
    unreadable::check(stored, &kind.as_str().replace('_', " "))?;
    Ok(View {
        revision: revision.map(layers::revision_hex),
        ..view()
    })
}

/// Refuses a draft that isn't an object or is larger than `max_kib`; `what` is "a profile", say.
pub(crate) fn check_draft(body: &Value, what: &str, max_kib: usize) -> ApiResult<()> {
    if !body.is_object() || body.to_string().len() > max_kib * 1024 {
        return Err(ApiError::unprocessable(format!(
            "{what} draft is a JSON object of at most {max_kib} KiB"
        )));
    }
    Ok(())
}
