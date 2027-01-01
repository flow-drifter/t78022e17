# 0450: A backup for a preset's lists

Issue: #3058. Builds on [0440](0440-the-account-of-a-presets-lists.md) (the account of a preset's lists). Related:
[0220](0220-shared-configuration-and-live-defaults.md) (what a provider inherits from a preset),
[0390](0390-hagezis-lists-moved-to-gitlab.md) (HaGeZi's lists moved to GitLab).

## Context

HaGeZi publishes the same files at GitLab and GitHub, minutes apart. GitHub has suspended the account several times. An
installation that reads one place gets no updates while that place is gone, until Picket ships another address.

## Decision

**A preset can name a backup** (`backup` in `feed-presets.json`): a module, its config, and the account there. HaGeZi's
has GitLab first and GitHub as the backup. Administrators have nothing to set. A provider has the backup while it names the
preset and reads the preset's own source. Removing the preset from the provider, or setting another source, ends it. An
edit that stays at the source, of a token say, doesn't.

**The provider's stored configuration never changes.** Core picks the module and config for one check (`feeds::source`).
Stored there, each switch would be an edit of the source, which starts the feeds' schedules and listing over and fills the
configuration's history. Feeds, history, schedule and settings stay as they are, and the usual checks of a new list apply.

**To the backup:** once the first source has failed as a whole for 24 hours, or for one hour if it isn't there or belongs to
another account, and for at least three checks. Each check that fails then asks the backup too, and Core stays with it only if
it works. So where the network or the proxy here is down, both fail and nothing changes. A rate limit, a missing route, a
missing file and a list over the download limit are no reasons. Nor is an outage that the server answers with `503` and a time
to wait: Core takes that for a pause, as everywhere. A check that is rate limited does count toward the hours and the three
checks: only the one that asks the backup has to fail for another reason.

Where the backup may be needed, the source that is read first has half of the check's time. So one whose downloads trickle in
leaves the other its turn.

**Back:** the first source is asked every six hours, at "Check now", and at each check while the backup fails too. Once it
works, Core goes back. The next switch needs the full time again.

**A switch never brings an older build.** The two places can be a build apart. So the source that isn't in use has to have
the same lists, whatever their commits' time, or newer ones than the last download, and each that it has must be read.
Otherwise it doesn't count as working. Only
a check of all the provider's feeds asks it, as one of some can't tell. For the source in use nothing changes: if the author
goes back to an older build there, Picket takes it under the usual limits.

**What the two sources share and don't.** The backup's config comes from the preset alone. A token that the provider sets
is for its own server, and never goes to the backup's. The provider's proxy and trust store count for both. A pause that
either server asks for while the backup is in use holds all of the provider's checks.

**What an administrator sees:** the provider's page says where the lists come from, since when and why. An alert
(`feed_provider_on_backup`) lasts as long. `feed_provider_other_account` comes for each source that belongs to somebody else.

**Modules:** what a module keeps of its last check has to mean the same to the backup's module. `github` and `gitlab` both
keep git's ids (`picket_git`), and a test holds the presets to these two. While a plugin is in the place of the first module
there is no backup, and none either while one is in the place of the backup's.

**Storage:** `feed_provider_state` has `backup_since`, `first_error` and `first_tried_at` (schema 122).

## Alternatives

- **Write the backup into the provider:** see above. A preset must also be of the provider's module.
- **A second provider for the backup:** bundles and history would be split between two sets of feeds.
- **One module that reads both places:** existing providers would have to change their module.
- **A switch that turns the backup off:** removing the preset does that.
