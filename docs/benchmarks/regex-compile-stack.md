# The stack that compiling a regex takes

How much of a thread's stack do the highest regexes that Go accepts take, on Core and on an edge (#2300)?
"Before" is `main` at `76a150629`, "after" the fix on top of it.

**Conclusion.** `regex-automata` recurses into each level of a regex while it compiles it. Before, that took up to
1.7 MiB of the caller's stack, and a Rust thread has 2 MiB. Now a regex with more than 100 groups and
repetitions is compiled on a thread with 8 MiB, 4.6 times what the deepest one takes. The caller needs at most
0.3 MiB, on Core, to translate Go's regex.

## Results

KiB of the caller's stack for the deepest regex, in a release build on arm64:

| step | where | before | after |
|---|---|---:|---:|
| reading a list's line | Core | 1,741 | 291 |
| compiling the regex to match with | Core | 1,759 | 2 |
| building the bundle | Core | 1,765 | 12 |
| loading the bundle | edge | 1,737 | 7 |
| matching a name | edge | 3 | 3 |
| dropping the bundle | edge | under 1 | under 1 |

The steps on their own, on arm64:

| step | KiB |
|---|---:|
| compiling to a `meta::Regex` | 1,758 |
| compiling to an NFA | 1,732 |
| translating Go's regex | 280 |
| comparing two syntax trees (Picket doesn't) | 83 |
| cloning a syntax tree (Picket doesn't) | 306 |
| parsing, matching, cloning and dropping what was compiled | 4 or less |

On x86_64 compiling takes 1,707 KiB and translating 249.

- **The deepest regex** is `(?:$b` × 332, `a`, `|$c)?` × 332. It is as high as Go allows, and `regex-syntax` adds a
  level to each group when it takes the shared `$` out. Without a shared part, `(?:a|b` × 499 takes 1,489 KiB.
- **The search.** 30 kinds of group (repeats of every kind, classes, alternations, shared prefixes, case flags), each
  alone and in pairs, then random sequences of three to six: 3,400 shapes, each as high as Go allows. None went deeper.
- **Memory.** Only the part of a stack that is used takes memory, and only while a regex compiles. An edge compiles a
  bundle's regexes one after another, so its peak is the same as before: 1.7 MiB for the deepest one.

## Method

A program outside the workspace linked the release build of `picket-rules` and `picket-bundle`, on GitHub's
`ubuntu-24.04-arm` runner and on an x86_64 machine. The search took the lowest stack address seen at any allocation.
The tables come from filling 16 MiB of the stack with a pattern before a step and looking for the lowest byte changed
after it.
