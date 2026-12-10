# 0009: Local browser sessions instead of Basic Auth

Issue: #142, including its comment on concurrent password changes.

## Context

The UI authenticated with HTTP Basic Auth. The browser resent the admin password on every
request, and core checked it against the stored Argon2id hash. A keyed cache of recent
verifications avoided an Argon2 run per request, and a five-second copy of the stored hash
noticed an offline `picket-core passwd`. Core had no logout (a browser drops Basic credentials
when it decides to), no session lifetime, and no way to end an open UI WebSocket when the
password changed. A password change verified the current password and then wrote the new hash
in a separate step, so two changes made with the same current password could both succeed. A
hash read already in progress during a change could also put the old hash back into the cache,
so the old password worked for up to five more seconds.

The protections around it stay: the network and `Host` allowlists, no CORS, `X-Picket-UI` on
mutations, the security headers, the WebSocket `Origin` check, bounded concurrent password
checks, per-host admission, and the failed sign-in limit with its alert. (Mutations also needed
a JSON body; [0010](0010-raw-file-uploads.md) replaced that rule with each endpoint's own media
types.)

## Options

Where sessions live:

1. In `core.db`, so they outlive a restart.
2. In memory, bounded, so a restart ends them.

How a browser presents one:

1. A cookie core sets: `HttpOnly`, never readable by the page.
2. A bearer token the page keeps (JavaScript storage) and sends in a header.

How a password change takes effect:

1. Keep verify-then-write, and also end sessions afterwards.
2. Compare-and-swap: the write applies only if the stored hash is still the one the current
   password was verified against.

## Decision

In-memory sessions, a cookie, and compare-and-swap. A restart is rare and signing in again is
cheap. Keeping no session state on disk means there is nothing to protect, expire or migrate
there. The page never holding the token keeps it out of reach of script running in the page.

### The four parts (`web::auth`, `web::session`, the guard)

- **Verification** (`AuthState::verify`) checks a user name and password against the stored hash,
  read from `core.db` at each check (no cache), under the existing concurrency, admission and
  failed sign-in limits. It yields an `Identity { provider, subject }` (`local`, `admin`). A
  future OpenID Connect verifier yields another provider and the issuer's subject, so identities
  of different providers never collide.
- **Sessions** (`Sessions`) map a token's BLAKE3 hash to the identity, its start and its last use.
  They know nothing about passwords.
- **Authorization** (`auth::authorize`) decides whether an identity may use the UI API. Today
  that is the local admin only. The guard calls it on every API request after the session check,
  so a verified identity alone is not enough.
- **The guard** (`web::protect`) resolves the session for every `/api/ui/v1` request except
  signing in and out, and puts `Authenticated` into the request. Handlers that need to know who
  is calling (the password change) read it from there. No handler checks credentials.

### Session contract

- `POST /api/ui/v1/session` with `{user, password}` signs in. It answers the session's view and
  sets the cookie: `__Host-picket-session` (`Secure; Path=/; HttpOnly; SameSite=Strict`) over
  TLS, or `picket-session` (the same without `Secure`) with `web.tls = off`. Core reads only the
  name that matches the connection's scheme, so a cookie set over plain HTTP is never used over
  TLS. `GET session` shows the current session. `DELETE session` ends every session the request presents and clears the cookie. Each session has an `id` (in `GET session` and
  the sign-in's answer): 128 bits derived one way from its key, no credential. A sign-out retried
  by the UI names it (`DELETE session?session=<id>`): core then ends only that session, and when
  the request presents any other current one (another tab signed in since, replacing the shared
  cookie or beside it: the cookie can't be cleared for one of them alone) it ends nothing and sets
  no cookie (`409 session_mismatch`; `503` with `Retry-After` while a session policy update keeps
  core from telling whether one is current). When it presents no cookie for the named session at
  all (another tab's sign-out may have cleared it while that session stays live), core can't
  confirm it ended: it ends nothing and sets no cookie (`409 session_unconfirmed`). Without
  `session`, a request that presents no current session gets `204` and the stale cookie cleared;
  with it, so does one that presents the named session's cookie after that session ended.
  Two limits are accepted; neither ends a session the user didn't ask to end:
  - A late `204` can expire a replacement cookie. If another tab's new cookie lands after a sign-out
    is sent but before its `204` arrives, the `204`'s `Max-Age=0` clears it by name and path. The
    new session stays live in core, and the user signs in again in that tab. An ordinary sign-out
    has the same limit.
  - A retry can't name a session the page never saw. If another tab replaced the cookie unseen and
    the first `DELETE` never completed, the retry names the older id and core refuses it. The
    session the first `DELETE` carried stays live until it expires; a fresh sign-out ends it.
- Behind a proxy that ends TLS, core runs with `web.tls = off` and the browser's page is
  `https://`. The `Origin` rule accepts that page, and the cookie keeps the plain name (the one
  core reads on its plain connection) but gets `Secure` whenever the sign-in's or password
  change's `Origin` is `https://`, so the browser never sends it over plain HTTP. Signing out
  expires it with the same name, path and attributes, `Secure` included when the sign-out's
  `Origin` is `https://`.
- The sign-in body is read before there is a session, so it is bounded at 8 KiB instead of the
  API's 1 MiB: stalled sign-ins can't hold much memory until their 30-second body deadline. The
  password change's body is bounded at 16 KiB. Both fit passwords at their 1024-byte limit even
  with every character written as a `\u` escape. Past the bound: `413`.
- Signing in ends the session the request presented once the password is accepted, before the
  new one is created, so at the cap it is that session, not another browser's, that makes room.
- Sign-in, sign-out, eviction at the cap and password changes are logged with the peer's
  address; a password change's row in the change journal carries it too. Failed sign-ins keep
  their counter and alert.
- The token is 32 random bytes from rand's OS-seeded CSPRNG, in base64url. Core keeps only its
  BLAKE3 hash. It never appears in a URL, a response body, a log line, the audit log or a
  configuration export.
- `web.session_idle` (default 1 h, 5 min to 7 d) and `web.session_lifetime` (default 12 h, at
  least the idle time, at most 30 d) are read at each check, so a change applies at once. Idle
  time counts from the last API request of any open tab. The lifetime is a hard bound. There is
  no separate user-inactivity timer: an open tab that keeps reading keeps its session until the
  lifetime ends. The UI WebSocket doesn't count as activity, its upgrade included. Nor does
  `GET session?activity=false`, which the UI sends to check its session while its socket can't
  connect, so an idle page retrying its socket doesn't keep the session alive. A plain
  `GET session` counts like any other request. Ages are read
  on core's clock (`Clock::instant`), so tests drive them with a manual time.
- Shortening the lifetime below the current session's age signs that browser out at its next
  request. The Settings page warns about this before the save (`LifetimeWarning`, from
  `GET session`).
- At most 64 sessions exist at once. A new one replaces the least recently used. Expired entries
  are dropped when they are checked and whenever a session is created.
- A password change ends every session and gives the browser that made it a new one. A restart
  ends every session. The offline `picket-core passwd` takes the data directory lock, so it runs
  only while core is stopped, and its password applies when core starts.
- A request without a cookie gets `401 unauthenticated`. A cookie that names no current session
  gets `401 session_expired`. Neither sets a cookie: a request the browser sent before a
  password change or a sign-in replaced its cookie can be answered after that replacement
  arrives, and clearing the cookie then would end the new session. An ended cookie names
  nothing, and the next sign-in replaces it. Only `DELETE session` clears the cookie. Neither
  answer sends `WWW-Authenticate`, so the browser shows no password prompt of its own.
- Every `/api/ui/v1` response carries `Cache-Control: no-store`, whatever answered it (a handler,
  the guard's refusals, a `401`): its content belongs to a session, and whether a shared cache
  sits in front of core depends on the deployment.
- The UI assets are public. They hold no data, and the page shows its sign-in form when the API
  answers `401`. Health, lists, the LAN CA downloads and the browser extension downloads keep
  their existing access rules.
- A UI WebSocket needs a session to upgrade. Core checks the session again on every 20-second
  ping (on core's clock) and whenever sessions end (sign-out, a password change, eviction). Once
  the session is gone, core closes the socket with code 4401.
- A browser may send several cookies of one name (another app on the same host name can plant
  one). Core checks up to 32 of them, so planted ones can't hide the real one.

### CSRF and fixation

- Signing in and out are mutations like any other. They need `X-Picket-UI: 1`, which makes a
  cross-site request a CORS preflight that core refuses, and sign-in's body is JSON. They
  need an allowed `Host`. When the browser sends `Origin`, it must be the page's own: an `https`
  origin, or `http` with `web.tls = off`, whose host and port equal the request's `Host`. A
  missing `Origin` is allowed (some clients send none), but `null` or another host or port is
  refused.
- `SameSite=Strict` keeps the cookie off cross-site requests as a second layer, not the only one.
- Core makes every token itself and issues a new one at sign-in and at a password change. A token
  planted in the browser beforehand never becomes a session.

### Password change

The write is `UPDATE ui_account SET password_argon2id = ?new … WHERE name = 'admin' AND
password_argon2id = ?verified`. When no row matches, another change got there first, and the
request gets `409 conflict`. Of two changes made with the same current password, exactly one
applies. With no hash cache there is no older read to put the old hash back. Ending every
session and creating the new one happen in the same writer step as the update.

A sign-in can verify against the old hash while the change commits. The session store keeps a
credential generation. A sign-in reads it before it reads the stored hash, and creates its
session only if the generation hasn't moved. The change commits and moves the generation under
one lock (`Sessions::change_credentials`), and creating a session takes the same lock to check
the generation and insert. So such a sign-in either created its session before the commit (and
the change ends it with the others) or finds the generation moved and creates none. No session
is created from the old password once the new hash is stored. Holding the lock across the commit
delays only sign-ins; requests check sessions without it.

### Cookies and ports

Browsers scope cookies by host name, not by port, even with the `__Host-` prefix. Another web app
served from the same host name on another port can read and overwrite core's cookie. Give core a
host name of its own in `web.names` instead of one shared with other web apps on that machine.
The Web and access settings say so.

## Consequences

- Scripts that used Basic Auth against the UI API must now sign in with `POST session` and send
  the cookie. Automation tokens are separate future work (#142 scope).
- The UI reads `GET session` once at startup: a browser without a session is asked for the
  password at once, and one with a session is offered sign-out.
- The UI keeps the current page mounted under its sign-in form when a session ends, so the route
  and any drafts are still there after signing in again. The page is hidden and inert meanwhile,
  and cached answers no open page shows are dropped. What the page shows stays: dropping it would
  unmount forms behind their loading states, drafts and all. Every query is read again after
  sign-in, and the event socket reconnects.
- A socket closed with 4401 makes the UI ask `GET session` first. The browser that changed the
  password holds the new session, so it reconnects. Any other browser gets `401` and signs out.
- The OpenAPI document declares the cookie as its `session` security scheme. `signIn` and
  `signOut` are marked `security: []`, and a unit test checks that list against the guard.
- A sign-in that races a password change can fail with the new password, if it read the
  generation before the change and the hash after it. Trying again succeeds.
