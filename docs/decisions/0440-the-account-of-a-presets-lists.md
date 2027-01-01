# 0440: The account of a preset's lists

Issue: #3058. Related: [0390](0390-hagezis-lists-moved-to-gitlab.md) (HaGeZi's lists moved to GitLab),
[0430](0430-plugins-in-the-place-of-built-in-modules.md) (plugins in the place of built-in modules).

## Context

A bundled preset names its project at GitHub or GitLab by the account's name. When an account is deleted, somebody else
can register the name and publish any list under it, and every installation with the preset would take that list.

## Decision

**A preset names the number of the account** that its project belongs to (`account` in `feed-presets.json`): GitHub's
`owner.id`, or GitLab's `namespace.id`. An account keeps its number when it is renamed, or suspended and restored. Whoever
registers the name later gets another one.

**The module asks for it before it reads anything new.** As before, a check first asks git for the branch's head, and if
that hasn't moved and no file is still to be read, that is all. Otherwise the module asks the host for the project by its
name, compares the account's number, and goes on **by the project's own number**. GitHub's raw files have no such address:
they are asked for by name, and checked against the blob id that came by number. So nothing comes from a stranger who gets
the name after the check. This takes one request per push, and one for each new feed, whose history is read by number too.
While the check fails, it is asked as often as the provider is checked then: at most about once an hour after the first hour.

**Another account, or one that can't be read, is a failed check.** The lists in place stay. For another account there is an
alert at once (`feed_provider_other_account`). It says what to do, and ends with the next check that reads something new from
the source, or with an edit of the source. An unchanged head doesn't end it: a stranger can have a copy.

**Core adds the number for the check alone** (`feeds::source`). It is no setting, and not in the provider's stored
configuration: there it would look like an edit of the source, which starts the feeds' schedules over. So existing
providers have the check from the first start of this release on, before they take their next list.

It counts for every provider that reads the preset's own source, whether or not it names the preset: the upgrade to 1.0.4
moved providers that name none to HaGeZi's mirror. Another project, branch or folder is the administrator's choice, and those
providers are as before. So whoever trusts a new owner before an update of Picket does can still read the project, by naming
its default branch.

**A plugin in the module's place doesn't get the number**, as nothing says that it knows what to do with it. Core decides that
anew for each check, so the check is back as soon as the built-in module runs again.

## Not covered

If a stranger had the name while git was asked for the head, and the account had it back a moment later, the module would
ask the account's project for the stranger's commit. That project doesn't have it, unless the stranger's is a fork of it at
GitHub, which serves the commits of forks too.
