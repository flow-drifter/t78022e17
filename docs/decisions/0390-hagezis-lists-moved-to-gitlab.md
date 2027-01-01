# 0390: HaGeZi's lists moved to GitLab, and existing providers with them

Issue: #2999. Related: [0220](0220-shared-configuration-and-live-defaults.md) (what a provider inherits from a
preset), [0250](0250-production-upgrades.md) (upgrade steps).

## What happened

On 31 December 2026 the GitHub account `hagezi` was gone, and with it the repository that the preset `hagezi` read. It
had been gone in August too. The author keeps a mirror at `https://gitlab.com/hagezi/mirror`, with the same files in
the folder `dns-blocklists`.

## Decision

**A download module `gitlab`**, as `github` is one, with a folder: `files` are paths in it. So the files of the mirror
have the names they had in the repository, and nothing that names a file, a feed or a provider has to change.

**The upgrade to 1.0.4 moved existing providers.** (Its step went when 1.0.4 became the oldest release to update
from.) A `github` provider of `hagezi/dns-blocklists` on its
default branch reads the mirror afterwards, whether or not it names the preset and whatever its id. This is the one
case where Picket points a provider to another address without being asked:

- The lists would get no updates, and an administrator would have to notice and rebuild the provider by hand.
- The account is gone, and whoever registers the name again could serve any list under it. A provider that still
  asks there would take it.

What moves is the source alone. Ids, `files`, `exclude`, options, schedule, proxy, trust store, enabled state, lists and
history stay. What `github` remembered of its last check goes. The feeds keep what is known of their changes, unlike
after an edit of the source, because the lists are the same ones: a first download with the content of the last one
is no update, a newer list is an ordinary one under the usual limits, and one that fails leaves the list in place. A
GitHub token isn't sent to GitLab: the provider no longer names it, the secret itself stays. The configuration history
has an entry with the old and the new source.

A provider on another branch, or of another repository, stays as it is. If it names the preset, which is a `gitlab` one
now, it is detached: the settings it had are set in the provider itself.

## A token stays with its server

A token that is set in a provider was given for one server, and only a save that sets another address sends it
there ([0220](0220-shared-configuration-and-live-defaults.md)). `gitlab` is the first module with a token and a default
address. So removing a preset, which names no address, isn't an approval of that default: the provider keeps the server
it had, as a setting of its own.

## Few requests

*Since [0470](0470-lists-over-git-instead-of-the-hosts-apis.md) the module asks git alone.*

gitlab.com documents 60 requests an hour for an address without a token. Git requests don't count towards it (its
[rate limits](https://docs.gitlab.com/user/gitlab_com/rate_limits/), read on 31 December 2026). Two `http` providers
that ask for the lists' addresses every two minutes would use that up. `gitlab` asks git for the branch's head, and
the API only after a push. For the mirror a push takes four requests for the folder, one for the commits and one for
each changed list. It is pushed about three times a day.

Files over 10 MB have a limit of 5 requests a minute in the files API, but only at the address that answers with
base64. The module reads the raw one: seven requests for an 18 MB list in a row were answered.

The mirror is a single commit without a parent, rewritten at each push. Its commits say when the last push was, and
nothing about earlier ones, so a new provider learns its schedule from nothing. It also means that a push can remove
the commit a check began with. The module then starts over at the new head, once, so that a check's files come from
one commit.

## Alternatives

- **Two `http` presets** (#2997, never released): one provider for each list, so an existing provider would have had to
  be split, and the feeds moved to other providers and file names.
- **Leave existing providers alone:** see above.
