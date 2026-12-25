# ET Open through core and from its publisher (#2258)

`suricata-update` 1.3.8 and Suricata 8.0.9, ET Open version 11363 of 2026-12-24 (its archive is the
same for 7.0.3, 8.0.7, 8.0.9 and 9.0.0), default settings, once from the publisher and once through
core over HTTPS. Before: `block-common.rules` and `ids-common.rules` together. After:
`suricata/all.rules`. Presets: Emerging Threats Open and its IDS alerts.

| | Publisher | Before | After |
| --- | --- | --- | --- |
| Rules, disabled ones included | 69,808 | 51,154 | 69,808 |
| Enabled for flowbits | 136 | 0 | 136 |
| Enabled | 53,821 | 51,090 | 53,821 |
| Enabled by the publisher only | | 2,731 | 0 |
| Enabled through core only | | 0 | 0 |
| Another revision | | 0 | 0 |

All counts include the 458 rules that Suricata brings itself (394 enabled). `suricata -T` loads
53,821 rules from both, none fail.

- **The 2,731 missing rules:** 2,600 are in 24 files that no preset had (`emerging-web_server`,
  `emerging-retired`, `emerging-netbios` and others). 131 are disabled rules that `suricata-update`
  enables.
- **292 rules enabled for flowbits** is the count with `--no-ignore`, which adds
  `emerging-deleted.rules`. By default `suricata-update` skips that file, and the presets leave it out.
- **130 rules need a flowbit that no enabled rule of their own file sets.** With only
  `block-common.rules`, 53 enabled rules lack every setter of a bit they need, and with only
  `ids-common.rules` one does. With all files none does, even without the disabled rules.
- **What Picket blocks** is unchanged: the 12 blocking feeds have the same 15,118 names and addresses
  before and after.

## Size in core.db

16,059 of the 69,350 signatures are disabled: 10.0 of 46.2 MB of text.

| Table | Enabled only | With disabled | Rewrite of every row |
| --- | --- | --- | --- |
| `WITHOUT ROWID` (before) | 82.1 MiB | 101.0 MiB | 0.10 s, 0.13 s |
| Ordinary (after) | 53.2 MiB | 68.1 MiB | 0.08 s, 0.09 s |

Most rows are about 1 KB, over what a page of a `WITHOUT ROWID` table keeps in place, so each took an
overflow page of its own.
