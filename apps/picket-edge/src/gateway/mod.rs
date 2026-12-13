//! The gateway's own traffic on a UniFi edge (#729): which local DNS queries are the gateway's
//! ([`origin`]), from the kernel's socket table ([`sockdiag`]).

pub mod origin;
pub mod sockdiag;
