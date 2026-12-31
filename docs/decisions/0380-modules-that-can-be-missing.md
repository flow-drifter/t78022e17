# 0380: Modules that can be missing, and change while Core runs

Issue: #2989. Later parts: #2990 (running a plugin), #2991 (uploading one), #2992 (newer versions of built-in
modules), #2993 (lookup modules). Related: [0220](0220-shared-configuration-and-live-defaults.md) (what a provider
inherits), [0240](0240-instance-backup-and-restart-recovery.md) (backups).

## Context

A plugin is a download module that is a program of its own. It can be missing: after a restore, with a damaged file,
or because somebody removed it. Core used to end with exit 78 if a stored provider named a module that it doesn't
have. The set of modules was fixed at the start. And about 20 methods of a module are called while the whole
configuration is read, validated and saved, partly inside database transactions, which can't wait for another process.

## Decision

**A plugin always has a stand-in, whether or not its program is there** (`picket_download::Plugin`). It implements
`DownloadModule` like a built-in module. `check`, `history` and `maintain` go to the program through `Runner`. All
other methods answer from memory: from what the plugin says of itself (`ModuleDescription`) and from what it said of
each stored configuration (`ConfigDescription`). So the places that ask for a module need no special case for one that
is missing, and Core starts, checks a backup and saves other objects without the program.

**What is stored** (`core.db`, schema 120):

- `plugins`: the module's name, the identity of the build, and its description. A row is how Core knows that a name is
  a plugin's. It stays while a provider names the module. A name without a row is a mistake, as before: Core refuses
  to start (exit 78), or to restore the backup.
- `feed_providers.plugin_answer_json` and `plugin_identity`: what was said of the configuration in the same row, and by
  which build. An answer of another build doesn't count: two builds often carry the same version number while a module
  is being written.

What a plugin says is checked and limited once, as it arrives (`plugin::check_module`, `check_config`). A stored answer
that is damaged makes that plugin wait. It doesn't stop Core.

**One registry for all of Core.** `Registry::get` decides which module a name gives. A check takes its module when it
starts and keeps it to the end, also for what it stores and for the formats it looks up. The next check takes the one
that is there then. A change in the registry is no edit of a source, and cancels nothing.

**Core asks a plugin outside a transaction only.** The configuration to ask about is often known only inside one: a
save is built from the model that it locks. So the save runs, and an answer that is missing is noted. If any is, the
transaction is rolled back, Core asks, and applies the same change again, provided that the configuration's revision
hasn't moved. Otherwise the save is refused with `409 plugin_changed`. It is given up after 16 questions, and one
question after 20 seconds. A refusal is forgotten once the save ends. The save that stores an answer compares its build with
the row in `plugins`; a row whose configuration stays the same keeps the answer it has. Batches of the file list and other
changes that Core puts together itself leave a provider's configuration as it is, so they need no new answer. If one
ever does, it is refused, and nothing is half stored.

A provider of a plugin runs with the configuration in its row, the one there is an answer for. A load never replaces
it with what the defaults of today would give, as it does for a built-in module: that needs the plugin's word.

Built-in modules are asked directly, inside a transaction too. Those methods look only at their arguments, and the
module can't be missing or hang.

**Two answers come with a check now**, since they depend on the provider's state and not on its configuration:
`ProviderCheck::forget_listing`, and `state_after_edit`, the state to go on with once `files` or `exclude` are edited. The
second is stored (`feed_provider_state.state_after_edit_json`). An installation that is updated has none until the next
check of each provider: until then, an edit doesn't shorten the six hours that `github` waits after a listing that it
couldn't finish.

## A provider that waits

Its feeds keep their last version. Nothing is checked, looked up or maintained for it. What asks for a check (the
schedule, an SQS message, an edit) stays, so that it is done when the plugin is back. "Check now" answers `409
module_waiting` with the reason. One alert per plugin (`plugin_missing`) names the providers. It follows who waits
without being raised again, also over restarts, and ends when the plugin runs or no enabled provider uses it. There is none
for a plugin that somebody switched off ([0430](0430-plugins-in-the-place-of-built-in-modules.md)).

The provider can be renamed, switched off, scheduled differently and deleted, and its files can be chosen. Its `config`
can't change. When the plugin is back in the same build, nothing counts as a change of the source.

## Another build of a plugin

The switch is #2991's. It is to treat a new build as an update of Core treats a built-in module that changed:

- Another default in the schema, or another preset, changes the configuration of the providers that inherit it. If the
  new build accepts that configuration, this is an edit of the source, with a new source generation and a check at
  once. If it refuses it, the provider keeps the one it had.
- Another normal form of the same configuration changes nothing that is stored, until the provider is saved.
- Another location, pause scope or epoch key counts from then on. It is no edit of its own.
- The state of the last check is handed to the new build as it is.

So the switch asks the new build about each stored configuration and about what each would become with the new
defaults. In one transaction it stores the row, the answers and the configurations that change, as an edit does
(`persist_feed_provider`). Then it changes the registry.

## Not chosen

- **A state "module missing" that each caller handles.** About 60 places ask for a module. Each would need to keep the
  stored definition, and one that forgets it loses the defaults and with them the state.
- **One `describe` for built-in modules too.** It would give the same answers over a detour.
- **Asking only before the save.** A test with real modules as programs asked 1,282 of 1,294 new questions from inside
  the write transaction.
