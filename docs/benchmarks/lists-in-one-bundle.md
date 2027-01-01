# What lists in one bundle do to each other

Why a block bundle keeps each list's exceptions and cancellations to that list, and why all lists still
share one bundle. Measured on 22 December 2026 for #1706, before the code existed: the decisions with an
offline prototype on `078a2101`, the sizes on `5037e579`. The data are the 114 public lists of the
[capacity baseline](filter-capacity-baseline.md), with exact Plain names. The decisions used two downloads of
them from earlier the same day. Figures marked ¹ are from the first.

[Decision 0310](../decisions/0310-feed-local-exceptions.md) still rests on this. What was built has
[measurements of its own](feed-local-exceptions.md).

**These are x86-64 results from a development machine, not from a Cloud Gateway Fiber.**

## Conclusion

- **Lists have to be kept apart.** When an exception still applied to every list and ended the checks of the
  answer, the 114 together blocked 5¹ of the 235 names that their exceptions name. Each by itself, they
  blocked 210.
- **Leaving exceptions out is no shortcut.** With few lists it blocks far more than the lists mean to.
- **A bundle for each list** keeps them apart too, but takes more memory and a lookup in each.

## Exceptions

The names are those that an exception names, so the counts say nothing about ordinary traffic. A name counts
as blocked when its A, AAAA or HTTPS lookup is, at the name or anywhere in the answer recorded over Cloudflare
DoH. "Applied" means to the blocks of the same list. Of the 334 exceptions, 65 name a host without a final `|`
and 195 with one (`@@||name^|`). The other 74 were left out of both columns on the right.

| Lists | Names | Each list by itself | The 65 applied | The 195 too |
| --- | ---: | ---: | ---: | ---: |
| AdGuard DNS filter | 204 | 40 | 129 | 42 |
| With OISD Big and StevenBlack | 204 | 88 | 135 | 88 |
| With HaGeZi Ultimate and TIF | 204 | 114 | 139 | 114 |
| The seven that have exceptions | 235 | 176 | 189 | 176 |
| All 114 | 235 | 210 | 213 | 210 |

- **Test small mixes.** In the full mix other lists block nearly all of these names, which hides mistakes.
- **With no exception applied,** AdGuard's list alone blocked 131.
- **The two names more** with AdGuard's list are blocked by wildcards, which carry no exclusions.
- **Unusual names.** An exception `@@||name^|` doesn't exempt names with other bytes below it
  (`x!.name`). Reading it as `@@||name^` changed none of the recorded answers, but lost 100,800 blocks in
  199,680 cases made for it. That is why 0310 has the separate form `ordinary`. Since then a complete name is
  read as `@@||name^` after all (`docs/hostname-policy.md`, "Which rules go where", row 10), and `ordinary`
  holds the rest.

**Checking the answer after an exception** (#1708). A list that exempts the query name can still block an alias or
address in the answer. The alternative was that it skips its own check of the answer. That blocks less:
0¹ names instead of 40 with AdGuard's list alone, 171¹ instead of 176 with the seven, 208¹ instead of 210 with
all. But the edge would need to know for each query which lists exempt the name. Ending all checks at an
exception, as before, also loses blocks of other lists: one name was first blocked at its fourth alias. The
[final comparison](filter-capacity-final.md) measured the chosen way again.

## Cancellations

The lists had 485¹ different `$badfilter` rules, counted for each list. 78¹ of them cancelled 120¹ rules of other
lists. Keeping them to their own list (#1707) blocked 73¹ instead of 40¹ of the 74¹ names this concerns.

## One bundle or one for each list

With a 224 MiB pattern budget and each list's exceptions kept to it. The input has one list twice.

| | Names held | At rest | Planned peak, patterns replaced |
| --- | ---: | ---: | ---: |
| One bundle | 19,731,665 | 261.3 MiB | 336.2 MiB |
| A bundle for each list | 28,559,010 | 355.0 MiB | 381.5 MiB |

- A name that several lists have is held once in a shared bundle, and a block covers the names below it from
  every list.
- **A second bundle costs a second lookup.** Of the seven lists with exceptions, AdGuard's in a bundle of its own
  took the lookup of an unrelated name from 978¹ to 1,483¹ ns.
- **Replaced since:** a name takes less memory ([packed names](packed-names.md)) and patterns take less
  memory and time ([text patterns](text-patterns.md)). The numbers of names still hold.

**Not worth it: dropping exclusions that another list makes useless.** If list A blocks a name except for one below
it, and list B blocks that one and all below it, A's exclusion has no effect. Leaving out 50 such exclusions of
107 saved 1,808 bytes of conditions, but the changed values made the names 2,473 bytes larger. A's block would
also have to be built again whenever B stops blocking the name.
