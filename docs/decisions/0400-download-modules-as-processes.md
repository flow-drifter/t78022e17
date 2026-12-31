# 0400: Download modules as processes of their own

Related: [0380](0380-modules-that-can-be-missing.md) (modules that change or are missing while Core runs),
[0100](0100-download-crate-and-archives.md) (the module contract), #2990.

## Context

Whoever writes a provider module had to build Core with it. A module should be a file that is added to a running
Core. It is trusted like a built-in module, but Core must survive its crash, hang, nonsense or hunger for
memory.

## Decision

**A plugin is a program, started once for each call.** `picket_provider_sdk::plugin::main` turns a module into
one, without a change to the module. `picket_download::process::Program` runs it. A process is the only
border that holds against a crash, and starting one takes a few milliseconds
([measurements](../benchmarks/download-modules-as-processes.md)). One process per call keeps nothing between
calls, so one check can't spoil the next.

**No sandbox.** A plugin runs as Core's user. The limits below protect against mistakes, not against intent.

**The module's context becomes questions.** Requests, the clock, slots, pauses, the provider's store and the free
space on the disk stay Core's. The plugin asks for them over its stdin and stdout, and Core answers from the check's own
`Ctx`. So proxies, certificates, refused addresses and limits hold without a second implementation. The plugin writes
files itself, in the check's scratch folder, and hands a finished list over by name. Core checks the result
as it arrives.

**The SDK's own types are the messages**, as JSON beside raw bytes. There is no second set of types to keep in
step. The price is that a change of an SDK type can change a message, so a test compares each with a stored copy.
`PROTOCOL` rises with any change, and Core runs only plugins with its own number. An old plugin is built again;
nobody has to keep two forms readable. A new field that is left out when it has no value, such as a module's name, is no such
change: either side ignores a field that it doesn't know in what a module says of itself.

**A body is pulled**, 256 KiB at a time. A module that stops reading holds up nothing but itself, with no window to
keep account of.

**Core sets the limits from outside**, right after the start and before the plugin gets its job: 512 MiB of private memory
(`RLIMIT_DATA`), no memory dump, and `oom_score_adj` 1000. They hold for any file, also one that wasn't built with our
SDK. A dump limit of 0 isn't enough: where `core_pattern` is a program, the kernel sends it the memory all
the same, secrets included. A limit of 1 stops that. (If Core itself may write no dump, the limit stays 0, and a plugin's
memory goes where Core's would.) `oom_score_adj` has to be 1000: the kernel counts it as that many thousandths of the
memory limit, so with 500 a large build in Core would weigh more than a small plugin.

**`OOMPolicy=continue` in Core's unit.** systemd's default stops the whole service when the kernel ends any of its
processes for memory. Checks have at most 4 slots, and 8 more while they download, so up to 12 plugins can
run, more than `MemoryMax` holds if each took its limit. Then the kernel ends plugins first.

**A plugin ends first, but not always alone.** Only if Core itself is near its memory limit at that moment can it be
ended too, because it needs memory in the instant before the plugin's is back. systemd then starts Core again, with its data intact.
With a Core of 1 GiB that never happened, with one of 1.6 GiB in most runs
([measurements](../benchmarks/download-modules-as-processes.md)). It takes one of the largest builds and a plugin near its
512 MiB at once; a plugin that downloads uses about 7 MiB. Fewer plugins at a time wouldn't help, as one is
enough. A cgroup for plugins would separate them, but Core would have to manage cgroups, and couldn't in a plain
container.

**A check that Core didn't survive waits before it is tried again.** Otherwise it would be due again at the next start, and
could end Core over and over. Core stores when a check begins to run its module, not while it
waits for its turn. If one never ended, its provider waits as after an
error, one minute and then twice as long each time, up to an hour, without an alert of its own. This holds for every
module. An orderly stop (a restart, an update, a reboot) takes the mark back: such a check starts again with Core. The check has
ended only once its feeds are recorded too. Its cause is stored with the mark, so one that "Check now" started is repeated,
whatever the schedule says.

**What a plugin writes and uses is Core's to show.** Its lines (100 a minute for each run) and its failed calls (100 a
minute) are in Core's log. Diagnostics finds them by the plugin, which each line has as a field of its own; there is no second log.
`plugin_cpu_ms` and `plugin_mem` are sampled with Core's own usage every 30 seconds, for each plugin. Most plugins live for
seconds, so each process is looked at once a second while it works, and once more right before its end is waited for, when its
CPU time can still be read. A killed run counts too, and nothing counts twice. What a process uses in the
moment after its last look is missing, and the kernel counts CPU time in steps of 10 ms. The memory is what the limit is about: the process's own, without
mapped files. In a chart, a step has the most of its samples, as the last one would mostly be 0. Core's own series leave plugins
out. An upload that isn't installed yet counts nowhere.

**The process group is killed before the process is reaped.** Afterwards its number could belong to another process, and a
child that the plugin left behind would stay.

## What we didn't do

- **WebAssembly**: modules use SQLite, TLS types and threads, and would have to be ported.
- **A shared library**: a crash or too much memory in it is Core's.
- **One process per module that stays**: it needs restarts, health checks and a way to cancel one of several
  calls. Lookup modules, which are asked many times a second, will need it (#2993); it can use the same questions and
  answers.
- **Core writing source files itself** to spare the pipe: a check of a 1 GiB file was no faster.
- **Keeping an old protocol readable.** Rebuilding a plugin is cheap, and only its author can.
