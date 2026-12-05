# 0041: LAN CA rotation without a previous root

Issue: #160.

## Context

A change of `lanca.zones` makes a new LAN CA root. Core used to keep the previous root trusted by
its own TLS clients (the DNSSEC validator's DoH to edge listeners) until every assigned managed
listener reported a certificate from the new root, stored those reports per edge and listener
(`lanca_served`), and refused the next zones change (`409 conflict`) while any listener hadn't.
An offline edge, or one that couldn't install its certificate, therefore held every later change
up, and the overlap bought little: devices still had to trust the new root, and their
interruption was the same with or without core's overlap. The rollout tracking, its storage
window, the prune task and the extra API states cost far more than that continuity was worth.

## Options

(a) Keep the overlap and add an escape (a "drop the previous root" action, or a timeout).
(b) Treat a rotation as planned, disruptive maintenance: replace the root at the commit, keep no
previous root, and show what each listener serves instead of waiting for it.

## Decision

(b).

- **The rotation.** The commit replaces the `lanca_roots` row (the table holds the current root
  alone) and journals `rotate_root` with the old and new fingerprints. Nothing about listeners is
  checked: an offline edge or a failing certificate never blocks the next change. Core's own TLS
  to edge listeners trusts the new root alone from the commit (`LanCa::trust_pem`).
- **Edges.** Each edge replaces its managed listener certificates from the root its config names:
  an online edge within moments, an offline one when it reconnects, straight from the root
  current then, however many rotations it missed (no intermediate certificate, no manual step).
- **What listeners serve.** Each edge reports `cert_roots` in `hello` and every heartbeat; core
  keeps the last report in the edge's live state (`EdgeLive::cert_roots`, memory only; heartbeats
  outlive sessions, so the state is read only while the edge has a session). `GET settings`
  `lanca.listeners` shows each assigned managed listener as `current`, `other_root`, `none` or
  `offline`. A change to an edge's report, or the end of its session, sends a coalesced
  `lanca_served` UI event. The table says nothing about devices.
- **Reachability.** A listener on another root is unreachable to core, not failing: a TLS failure
  is a connect failure for the DoH client (reqwest's `is_connect`, rustls' handshake inside the
  connector), so DNSSEC items wait instead of spending attempts towards `Indeterminate`, and the
  resolver tries listeners whose edge reports the current root first, before its four-target
  cut. `dnssec_unavailable`'s hint names the certificate state and lists the DoH listeners'.
  (Superseded by #72: the DNSSEC audit resolves from core through `dnssec.group`, not the edge
  listener path, so a rotation has nothing to coordinate with it, unless a member of that group
  is checked against a trust store holding the old root, which then needs the new one like any
  pasted trust store; decision record 0040, "Vantage point".)
- **An alert for the stuck case.** `lanca_listener_other_root` (delayed, default 10 min, in the
  alert-kind catalogue) is raised for an online edge whose managed listener serves another root
  or none, resolved when none does or the edge goes offline (`edge_offline` covers offline). Its
  hint names the usual cause: core's clock isn't synchronised, so every CSR gets `503`.

## Consequences

- Removed: `lanca_served` (table and its export filter), `lanca_roots.retired_at`,
  `LanCa::previous`, the prune task, `PreviousDropped` events, `lanca.previous`,
  `lanca.can_rotate` and the `409 conflict` of `PUT settings`.
- Between a rotation and an edge's re-issue, core can't validate DNSSEC through that edge's
  listener; the queue waits. Clients that trust only the new root reject the old certificate
  meanwhile, and clients that trust only the old root reject the new one: devices need the new
  root installed (so does a browser using the extension against an edge's HTTPS API, and a
  `trust_store` an operator pasted with the old root).
- The UI must drop `previous`/`can_rotate`, read `lanca.listeners`, and stop waiting for
  `previous_dropped`.
