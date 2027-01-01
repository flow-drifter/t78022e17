//! What a step of [`super::upgrade`] does to rows beyond their form ([`super::upgrade::Step::data`]). It
//! works on plain JSON and SQL: with today's types, an old step would change its meaning with them.

pub mod core_121;
