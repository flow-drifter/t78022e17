//! Core and its edges: the edge API and protocol, key pinning, delivery, releases and rollout,
//! interfaces and listener binds, LAN CA rotation, and the real edge end to end.

mod delivery;
mod e2e;
mod interfaces;
mod key_pinning;
mod lanca_rotation;
mod listener_binds;
mod protocol;
mod release;
mod rollout;
