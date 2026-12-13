//! The gateway's own traffic on a UniFi edge (#729): which local DNS queries are the gateway's
//! ([`origin`]), from the kernel's socket table ([`sockdiag`]), and the resolver loops a config
//! is refused for before it activates ([`loops`]), and the gateway's destination mode the
//! edge asks picket-edge-helper for, with the grants from its own answers ([`client`]).

pub mod client;
pub mod loops;
pub mod origin;
pub mod sockdiag;
