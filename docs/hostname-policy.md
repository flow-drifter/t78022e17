# Feed hostname and split-DNS policy

Feed ingestion applies UTS 46 to Unicode names and already encoded A-labels. To require
IDNA2008, enable **Strict hostnames** in the feed settings, or set
`format_options.strict_hostnames` to `true` in the feed definition. Changing it re-reads the
last accepted manual file or provider download. Provider imports are incremental merges. If a provider feed has only accepted imports (or a
settings replay was rejected), editing `format`, `format_options.domains_as`, or
`format_options.strict_hostnames` leaves existing entries active, including after a restart.
Future downloads and imports use the saved setting. If imports span both hostname policies,
an export uses compatible mode so it can carry every active rule. If imports span multiple
formats or `domains_as` settings, an export remains available for backup and marks
`mixed_format_settings: true` (refused on direct re-import so rules are not silently widened
or misread under one setting). The next accepted full source update replaces any mixed set,
including for an aggregate feed (closing older rules and earlier imports missing from that
source update, and counting those removals toward the change and drop limits once a source
run exists).

An accepted settings replay also replaces an aggregate feed's entries with those from its
last source file. This removes older rules missing from the file, even valid ones. Export
the active feed from **Overview** before changing the setting if you need those entries.
To restore them, switch back to the export's settings and merge it, or import it as a new
manual feed and add that feed to the same bundles. Check **Updates** for the replay result.
A rejected replay leaves the previous entries active. Compilation uses the active entries.

Core keeps the last full replacement file so a rebuild can identify rules that replacement removed.
A rebuild restores accepted rules using the hostname policy that accepted each file. Pending
settings changes go through the usual ingestion checks after recovery. Once a provider has
an accepted source file for the feed, a download that replaces aggregate entries counts its
removals toward the change and large-drop limits.

To check a file before import, run
`picket-core check-feed --format plain --strict-hostnames names.txt`. The default format is Adblock.

Strict mode checks the original Unicode spelling for NFC and the RFC 5892 character and
context rules, using the Unicode 17 IDNA2008 derived properties. It accepts ordinary ASCII
case variation in both spellings of a name, including `Bücher.com` and `XN--BCHER-KVA.COM`.
The strict option also checks ASCII labels. For example, `ab--cd.example.com` has a reserved
double hyphen in positions three and four. Feeds containing those names can use the default
mode. DNS owner fields accept leading-underscore service labels such as `_sip._tcp`. Queries use
wire labels. Re-import development feeds created with an earlier pre-release to apply
the new parser.

The edge answers IN queries for `.invalid` and `.onion` with NXDOMAIN. For `.localhost` it
returns 127.0.0.1 for A, ::1 for AAAA, and NODATA for other types. These defaults cover the
apex and its descendants. Unconfigured `.test` names receive NXDOMAIN. To resolve `lab.test`
or `.something` privately, create a forward zone with that suffix and the upstream group
for your DNS server. Attach it to the profile and select `fallback: none` (the default).
A zone at or below `.test` uses only its selected group, even if default fallback is requested.
The edge selects these local answers and forwards before it evaluates feed rules, including
hosts entries and DNS rewrites. Define private records on the DNS server for the zone.
Configured zones for `.local`, `home.arpa` and locally protected private reverse names also keep failures private.
The same routing applies when following CNAME rewrite targets. A CNAME question returns the
alias directly. Ordinary forward zones retain their configured fallback.

An undelegated final label in a feed produces an advisory from the bundled IANA root list.
For example, `printer.lan` remains usable. Public suffix boundaries, including private suffixes
such as `github.io`, come from the separately bundled Public Suffix List. A delegated TLD
with no explicit matching PSL rule gets a separate notice. Both datasets work
offline. During release preparation run `python3 scripts/refresh-dns-snapshots.py` and review
the data changes. The script validates both downloads before replacing the existing files.

The Unicode character table can be reproduced with
`python3 scripts/generate-idna-pvalid.py < Idna2008.txt` using the pinned [Unicode data file](https://www.unicode.org/Public/17.0.0/idna/Idna2008.txt).
