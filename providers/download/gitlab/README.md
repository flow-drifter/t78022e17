# `gitlab` download provider

The files of a GitLab project, on gitlab.com or a server of one's own, followed on a branch.

- **Config:** `project` (the whole path, such as `group/project`), and optionally `base_url` (default
  `https://gitlab.com`, with a path where GitLab runs under one), `branch` (default: the project's), `folder` (`files` are
  paths in it) and `token` (`${secret:name}`).
- **Token:** needed for a private project, and for more than gitlab.com's 60 requests an hour. Give a personal, group or
  project access token the scopes `read_api` and `read_repository`. It goes to `base_url`'s host only.
- **Check:** one git protocol v2 `ls-refs`. After a push also the tree of `folder` (100 entries a request, at most 20
  requests without a token and 100 with one), the commits, and the files whose blob id changed, through the files API's
  raw address.
- `version`: the blob id; `updated_at`: the newest commit touching the file; `state`: `{head, blob}`.
- **Rate limits:** a 429 pauses the providers on the server until `Retry-After` or `RateLimit-Reset`.
- `history()` reads the commits back 60 days or 20 changes, without root commits.

`crates/picket-git` holds what this module shares with `github`. The tests run against a fake GitLab
(`src/tests/fake.rs`), which Core's tests use too. Decision: `docs/decisions/0390-hagezis-lists-moved-to-gitlab.md`.
