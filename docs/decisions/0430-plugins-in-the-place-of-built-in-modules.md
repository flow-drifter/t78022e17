# 0430: Plugins in the place of built-in download modules

Issue: #2992. Builds on [0410](0410-uploading-plugins.md) (uploading plugins).

## Context

A list's source changes, and the built-in module that reads it stops working until the next release. A plugin with the
module's name can repair it at once. Later Core has the repair itself, and then nobody should have to remember the plugin.

## Decision

**A plugin's row in `plugins` says that it has the module, and `off` in that row that somebody doesn't want it to run.** There
is no second place that says which of the two runs. The order is:

1. Without a row, or with one whose plugin was removed, the built-in module runs.
2. With `off`, the built-in module runs too, whatever version the plugin has ("Switched off" below).
3. Else the plugin runs, unless a start of Core decides otherwise ("At a start").

A take-over by the built-in module at a start, and "Go back", remove the row. To use the plugin again, somebody uploads it again.

**Switched off** (`plugins::off`) is a choice that stays: over restarts, updates of Core, and in a backup. The row, the file and
the providers' settings stay. The built-in module stands in for the plugin, as for one whose file can't be read. Two things
differ: no notice says so, as somebody chose it, and only a person ends it.

- **Off** has the checks of "Go back", with the same warning for secrets that would go to another host. If the built-in module
  refuses the settings of a provider, switching off isn't refused: the providers wait then, and the reason says both. Their
  settings can be changed to what the built-in module takes. It runs once somebody asks for it ("off" again), or from the next start on.
  The providers of a plugin whose module isn't built in wait too, also those for lookups. No `plugin_missing` alert is raised.
  An open one is resolved, and so are those about failing checks, as nothing checks these providers now.
- **On** is what an upload of the same file would be: the plugin is asked about all settings, and a move of secrets needs somebody
  who agrees. If it refuses a provider, it stays off. It counts as uploaded on the release that Core has then.
- **An upload while it is off** installs the new file and leaves it off. The summary says so. Providers that wait get the
  settings that the new build gives them at once, as with any upload. While the built-in module runs, they keep their own until
  the plugin is switched on. If the plugin was switched off or on between the summary and the installation, or
  removed while it was off, Core refuses the installation (`plugin_changed`), as whoever confirms it was told
  something else about whether the plugin runs then.

A check or lookup under way ends with the program it began with, as at a replacement.

**An upload takes the module's place** at once, with the plan and the switch of every upload (0410).

**At a start** (`modules::built_in::at_start`) the plugin goes on if Core has the release that it was uploaded on, or if its
version is higher than Core's. Otherwise, or if the plugin can't run, the built-in module takes over, on two conditions:

- it accepts the settings of all the module's providers, by Core's rules for a save too;
- no provider with secrets would read from another host than with the plugin. Nobody agreed to that at a start.

If one isn't met, the plugin stays. If it can't run either, its providers wait, and the reason names both faults. Their
settings can be changed then to what the built-in module takes, so that somebody can go back to it.

A plugin's file that is missing, damaged or built for another plugin protocol is lost for good. One that is there but can't be
read may come back with its drive: the built-in module stands in, and the row and the file stay. What the plugin had said of
its providers goes, as they can change meanwhile. So a later start that can read the file begins with the built-in module
too, asks the plugin in the background, and then switches as an upload does (`plugins::switch::take_back`).

A notice (`built_in_module`) says which one runs and why.

**A failed start loses nothing.** An update of Core saves the databases before it opens them, and a failed start brings them
back, with the row. The file is removed after a confirmed start only (0410). If an operator installs an older release after a
confirmed start, that release has its own built-in module, and the plugin has to be uploaded again.

**"Go back to the built-in version"** (`plugins::go_back`) is the removal of such a plugin. It has the first condition too. For
the second one, the console shows the same warning as before an upload. The request names the providers and hosts that
the person was told of. If other secrets would move by then, or to another host, Core refuses; so it does with an upload.

**State.** A provider's state and those of its files go along to a plugin with a higher version than what ran before. To any
other one they don't, and neither back to the built-in module: it could have been written in a form that only the newer one
knows. The next check is a full one then. The lists, their history and the secrets that a module keeps for a provider stay.
A module has to take a state that it can't read for none; the built-in ones do.

**Presets.** A new release can have other presets. A built-in module's providers follow them at the start. A plugin has to be
asked first, so its providers follow after the start, in the background (`plugins::switch::follow_presets`). A provider
keeps what it has as its own if the plugin refuses the new settings. If the plugin doesn't answer, nothing is stored, and the
next start asks again.

**A plugin that crashes or hangs** isn't replaced by itself: its feeds keep their last version, and the alert about the
failing provider says how to go back. An automatic change would hide the fault, and could repeat.

**Settings form.** The console shows the built-in module's own form for such a plugin too, and below it the settings that only
the plugin has (`extra_settings`), from its description. As long as a provider sets one of them, there is no way back.

## Not chosen

- **A choice that is stored apart from the plugin's row,** such as a setting "use the built-in one". It would be a second
  statement about what runs. `off` is in the row that every reader of the table has in its hands already.
- **Removing the file when a plugin is switched off.** Then switching it on would need the file again, and that is what "Remove"
  and "Go back" are for.
- **Newer versions of built-in lookup modules.** The gateway runs its own copy of them, and two versions would judge the same
  name differently. The names stay refused.
