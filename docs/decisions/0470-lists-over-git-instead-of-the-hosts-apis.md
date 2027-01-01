# 0470: Lists over git instead of the hosts' APIs

Issue: #3076. Changes [0390](0390-hagezis-lists-moved-to-gitlab.md) (few requests) and
[0440](0440-the-account-of-a-presets-lists.md) (how the account is asked for). Related:
[0450](0450-a-backup-for-a-presets-lists.md).

## Context

After a push, `github` and `gitlab` asked the host's API for the file list, for the commits of each changed list, and
`gitlab` for the lists too. GitHub allows 60 API requests an hour for an address without a token, and reaching that paused
every `github` provider. Adding 90 lists from 57 repositories takes at least 237 requests, so hours. Most of them only
served the schedule, and came before the download.

Git over HTTPS counts towards neither limit. Both modules used it already to see whether a branch moved.

## Decision

**A check is git alone, and the same code for both hosts** (`picket_git::check`): `ls-refs` for the head, then a `fetch`
of the head's commit and folders without files (`filter blob:none`, `deepen 1`). That gives the listing and each file's blob
id. A list with another blob id is asked for by that id.

**The times of a list's changes** come from more commits (`deepen 50`, then 1,000, for a new list's history 5,000), and only
for lists that changed or are new. One answer serves all lists of a check. The times follow the first parents: that is when a
change came to the branch, and for the newest 20 changes of 90 lists it gave what the API gives. A history that is cut off
before 20 changes or 60 days is none: Core takes fewer changes for all there were, and would learn a quiet time that never was.

**Lists first.** The times are read after the lists are downloaded, and take a minute at most. Core reads the history of a new
feed after its list too. If that has to wait for a later check, it counts only what was before the first check, as the changes
since then are recorded by themselves. The one exception is a preset's source that isn't in use: whether its list is older has to be known
before it is taken. If the commits don't say so, that is an error.

**Nothing is kept of a repository.** The head's folders are small (0.6 MB for 57 repositories together), and some authors
rewrite the branch to one commit at each push, so that nothing of an earlier answer is of use. The state is what it was:
the last head, and each list's blob id.

**The answer is untrusted.** The reader is our own (`picket_git::pack`), on the DEFLATE decoder that Picket has: 32 MiB of an
answer, 300,000 objects, and 128 MiB unpacked, each size checked before memory is taken. Each object is named by the hash of
what was read. Deltas may only build on an earlier object of the same pack, so there is no recursion. One answer is
unpacked at a time in the whole process. Up to four checks run at once, so the most is 128 MiB of answers and 128 MiB
unpacked; the largest repository seen takes 79 MB. Lists go to the disk in pieces.

**Above 200,000 files and folders,** the listing has those that the provider's patterns reach, and if those are too many as well, the
files that a pattern names in full or a feed has. That is not looked for again until the next push, but a list that couldn't be
downloaded is asked for at the next check. An answer over the limits gives nothing: neither a listing nor a list of that
repository is read for six hours or until the next push. No list counts as missing for a limit.

**The account of a preset's repository.** GitHub redirects the address of an account's picture to one with the account's
number, and a repository's page to where it is now, if its owner gave it away or has another name. Neither is an API request. The API
is asked only if these two don't say that it is the account expected. GitHub's names can be taken by others as soon as an
account is renamed (and 90 days after one is deleted), so every push is checked. GitLab's API is asked as before. Nothing is used
before the answer, and each list is then asked for by its blob id: one that a stranger had meanwhile isn't in the account's repository.

**When git fails, `github` has a spare way** for the lists that are there: `raw.githubusercontent.com` by the branch's name, once
the last good check is half an hour old. Hosts change their limits without notice. Not for a preset's repository, as nothing
says whose the file is. That server keeps a file for five minutes, so it can't bring back an older one than the last good check
took. Each such check is logged, and keeps "can't list the files" open for a provider with patterns, until git lists them again. Between
them the provider's page has git's error.

**GitHub's rate limit for git** holds back git alone, and not Core's checks: a pause there would stop the spare way too. The module
remembers the time that GitHub gives. Without one of its own GitLab pauses the server's checks, as before.

## What it takes of a server

Git's partial clone, and objects asked for by their ids. GitHub has both, and GitLab has them switched on by default
(tested at gitlab.com and two servers that others run, January 2027). Where a server doesn't allow it, git
ends with an empty answer, and the error says so.

## Alternatives

- **A token for everybody:** works, and still does. It has to be made, set at each provider, and renewed.
- **`raw.githubusercontent.com` by commit id, as before:** it can answer 404 for a commit that git already has, and then
  keeps that answer for five minutes. Git has one answer for both.
- **Asking for commits by date** (`deepen-since`): a merge with an old parent ends the history there. One list lost 39 of its
  40 changes.
- **The API as the fallback:** it has the smallest limit, and its code would have to stay.
- **A library (`gix`):** many crates for two object kinds and one delta form.
