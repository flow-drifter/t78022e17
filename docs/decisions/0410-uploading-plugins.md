# 0410: Uploading plugins

Issue: #2991. Builds on [0380](0380-modules-that-can-be-missing.md) (a module that can be missing) and on the plugin
as a process ([0400](0400-download-modules-as-processes.md)). Later: #2992 (newer versions of built-in modules), #2993 (lookup modules).

## Context

A plugin is a program that can do all that Core can: read its secrets, change its data, use its network. There is no
sandbox. Every account is an administrator. So a stolen session, or a restored backup, must not be enough to bring a
program into Core.

## Decision

**Uploads are off until they are switched on where Core is started:** `picket-core run --allow-plugin-uploads`, or
`PICKET_ALLOW_PLUGIN_UPLOADS=1` for a drop-in of the unit or `docker run -e`. It isn't a setting, so it is in no backup, and
nothing in the console can change it. It allows uploading and replacing only: plugins that are installed run without it,
and can be removed.

**Three steps.**

1. **The password** and the file's size give a permit for one file. The password is checked like a sign-in, with the
   same limit on wrong ones. A permit counts for its session, for 15 minutes, and until somebody gets another one. The
   size is asked for here, because a browser often sees a refusal during the sending as a broken connection only.
2. **The file** goes into `staging/`, at most 200 MiB. Core checks that it is a program for this processor, starts it to ask
   what it is, and asks it about each provider of its module. That runs it already, which is why the password comes first.
   The answer says what would happen: which settings change, and which providers would read from another host. The
   console warns where such a provider has secrets, as they would go to that host. The hosts are what the two builds say of
   themselves; one that isn't known is said to be unknown. Whatever is wrong ends the permit and removes the file.
3. **Installing** it.

**The switch** (`plugins::switch`) makes a plan outside any transaction. The new build is asked about each stored
configuration; one that it refuses ends the upload, and so does one that Core's own rules would refuse with this build,
such as a clear value in a setting that the build marks as a secret. Where its defaults differ from those of the build before, it is asked
about the configuration that a provider gets with them. If it takes that, this is an edit of the source; if it or Core
refuses its own defaults, the provider keeps what it has. Then one transaction stores the plugin's row, the answers and the
changed configurations, provided that the configuration's revision hasn't moved since the plan (up to three plans). The
registry changes on the database's writer right after the commit, so that no save comes between the two. A check under
way ends with the program it began with.

**Files.** A program is `plugins/<BLAKE3 of its content>` in the data directory, written once, synced and renamed into its
place before a row names it. Its hash is checked before each run and at each start; a start runs nothing. A file that no
row names goes: after the last check that runs it, or once a start is confirmed. Not earlier, as a failed start may go
back to an instance with other plugins. A Core that is killed at any point has the old plugin or the new one.

**Backups leave the programs out.** After a restore on another machine the providers wait, and the alert names the
version and the file to upload.

**Removing** a plugin takes the password and the providers that the person was told of. If another one uses it by then,
nothing happens. As long as a provider names the module, its row stays (`removed`), so that Core knows what the provider
waits for. It goes with the last of them.

**A secret in a plugin's settings** is marked in its schema with `"format": "password"`. Core takes only one
`${secret:name}` reference there, wherever in the schema the mark is, and the console offers the secrets.

**Traces.** Each upload, replacement and removal is in the journal. An installed upload also raises an alert that
somebody has to resolve by hand.

## Not chosen

- **One request for password and file.** A wrong password would be noticed after the whole file was sent, and the
  summary would need a second password.
- **Programs in the backup.** A backup is restored by whoever has the file. It would bring programs along without the
  option and without the password of this instance.
- **Asking for confirmation before the program is started.** What there is to confirm comes from the program.
