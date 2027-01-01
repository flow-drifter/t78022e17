# 0410: Uploading plugins

Issue: #2991. Builds on [0380](0380-modules-that-can-be-missing.md) (a module that can be missing) and on the plugin
as a process ([0400](0400-download-modules-as-processes.md)). Later: #2992 (newer versions of built-in modules), #2993 (lookup modules).

## Context

A plugin is a program that can do all that Core can: read its secrets, change its data, use its network. There is no
sandbox. Every account is an administrator.

## Decision

**Every signed-in administrator can bring a program into Core.** An upload, a replacement and a removal ask for a session and
nothing more: no password, no option at the start of Core, and no alert that reports it. The journal records it. This is
deliberate. It means:

- Whoever has a signed-in session can run a program as Core. A stolen session is enough, and what that program has read or
  left behind stays when the session ends and the plugin is removed.
- Nothing tells the other administrators of an upload. (After a removal, `plugin_missing` does if providers wait.) Who wants to
  know has to look at the journal, and a program that runs as Core can change that too.

The first version of this record had all three: the password before an upload and a removal, an option that whoever runs the
machine had to set, and an alert for each installed upload. No release had them.

What protects a session protects this: the check of the origin and the `X-Picket-UI` header, so that no other site can use it,
and its end when it is idle or old, at a sign-out and with a change of the password.

**Three steps.**

1. **The file's size** gives somebody who is signed in a permit for one file, if there is room for it. A permit counts for
   its session, for 15 minutes, and until somebody gets another one. The size is asked for here, because a browser often
   sees a refusal during the sending as a broken connection only.
2. **The file** goes into `staging/`, at most 200 MiB. Core checks that it is a program for this processor, starts it to ask
   what it is, and asks it about each provider of its module. That runs it already, so the start is in the journal first;
   without that entry it isn't started.
   The answer says what would happen: which settings change, and which providers would read from another host. The
   console warns where such a provider has secrets, as they would go to that host. The hosts are what the two builds say of
   themselves; one that isn't known is said to be unknown. Whatever is wrong ends the permit and removes the file.
3. **Installing** it.

**The switch** (`plugins::switch`) makes a plan outside any transaction. The new build is asked about each stored
configuration; one that it refuses ends the upload, and so does one that Core's own rules would refuse with this build,
such as a clear value in a setting that the build marks as a secret. Where its defaults differ from those of the build before, it is asked
about the configuration that a provider gets with them. If it takes that, this is an edit of the source; if it or Core
refuses its own defaults, the provider keeps what it has, as settings of its own. A build that only doesn't answer, after a
timeout or a crash, hasn't refused anything: the upload ends with that and nothing is stored. Then one transaction stores the plugin's row, the answers and the
changed configurations, provided that the configuration's revision hasn't moved since the plan (up to three plans). The
registry changes on the database's writer right after the commit, so that no save comes between the two. A check under
way ends with the program it began with.

**Files.** A program is `plugins/<BLAKE3 of its content>` in the data directory, written once, synced and renamed into its
place before a row names it. Its hash is checked before each run and at each start; a start runs nothing. A file that no
row names goes: after the last check that runs it, or once a start is confirmed. Not earlier, as a failed start may go
back to an instance with other plugins. A Core that is killed at any point has the old plugin or the new one.

**Backups leave the programs out.** After a restore on another machine the providers wait, and the alert names the
version and the file to upload.

**Removing** a plugin takes the providers that the person was told of. If another one uses it by then,
nothing happens. As long as a provider names the module, its row stays (`removed`), so that Core knows what the provider
waits for. It goes with the last of them.

**Switching off** keeps the file, the row and the settings ([0430](0430-plugins-in-the-place-of-built-in-modules.md)). An
upload for a plugin that is off is installed and stays off.

**A secret in a plugin's settings** is marked in its schema with `"format": "password"`. Core takes only one
`${secret:name}` reference there, wherever in the schema the mark is, and the console offers the secrets.

**Traces.** In the journal (`config_changes`, `GET /config-changes`) are the first start of each uploaded file, with its
name, size and hash, also if nobody installs it, each installation, replacement and removal, and each time a plugin is
switched off or on. Entries stay for as long as `retention.short_term` says, 72 hours by default. The console doesn't
show the journal.

## Not chosen

- **One request that sends and installs.** There would be no summary to agree to, and a file that is too large would be
  refused only while it is sent.
- **Programs in the backup.** A backup would bring programs along that nobody uploaded to this installation. It would grow
  by up to 200 MiB for each, and the machine that it is restored on can have another processor.
- **Asking for confirmation before the program is started.** What there is to confirm comes from the program.
