//! Core and its edges: the edge API and protocol, key pinning, delivery, releases and rollout,
//! interfaces, DoH paths, LAN CA rotation, and the real edge end to end.

mod delivery;
mod doh_paths;
mod e2e;
mod interfaces;
mod key_pinning;
mod lanca_rotation;
mod protocol;
mod release;
mod rollout;
