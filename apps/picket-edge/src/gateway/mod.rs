//! The gateway's own DNS traffic on a UniFi edge (#729): which local DNS queries are the
//! gateway's ([`origin`]), from the kernel's socket table ([`sockdiag`]), and the resolver loops
//! a config is refused for before it activates ([`loops`]).

pub mod loops;
pub mod origin;
pub mod sockdiag;
