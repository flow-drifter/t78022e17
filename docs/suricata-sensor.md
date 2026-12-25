# Giving a Suricata sensor Picket's rules

Core downloads Suricata rules such as Emerging Threats Open once and serves them on its downloads
ports, so that a sensor (Suricata 8.0.7 or later) gets the rules that it would get from their
publisher.

| Path | Signatures |
| --- | --- |
| `/lists/suricata/all.rules` | Of every Suricata feed, whatever bundle it is in. Use this one: some rules check flowbits that rules of other feeds set. |
| `/lists/<bundle>.rules` | Of one bundle's feeds. |
| `<file>.md5` | The MD5 of the file, by which `suricata-update` sees that it has the current one. |

- A rule that its publisher ships disabled is a comment, as in the publisher's file.
  `suricata-update` enables those whose flowbits an enabled rule checks. Picket never blocks a name
  or an address because of a disabled rule.
- Where feeds have the same SID, the higher revision wins, then the first feed: in a bundle's order,
  and by feed id in the file of all feeds.
- A feed whose original Suricata signatures are set to Ignore isn't in the files. One that is
  switched off keeps the rules it has. A deleted one takes them along.
- A file that a sensor fetched with signatures and that has none left is served without any, so the
  sensor drops them too. One that never had any, and that of a deleted bundle, is `404`;
  `suricata-update` then goes on with its last copy, so remove the source of a bundle you delete.

## Install the rules

Add the presets **Emerging Threats Open** (blocks names and addresses) and **Emerging Threats Open
(IDS alerts)**, or only **Emerging Threats Open (IDS only)**, which blocks nothing. Both ways cover
every file of ET Open but `emerging-deleted.rules`, which `suricata-update` skips as well.

## Add core to suricata-update

The sensor must reach core's downloads port (8444 by default) under one of core's names, such as
`picket.home.arpa`, and trust its LAN CA. Without that, `suricata-update` reports
`CERTIFICATE_VERIFY_FAILED` and goes on without the rules. Fetch the root and compare its
fingerprint with the one under Manage → LAN CA:

```sh
curl -k https://picket.home.arpa:8444/lanca/ca.pem -o picket-lan-ca.crt
openssl x509 -in picket-lan-ca.crt -noout -fingerprint -sha256
# Debian, Ubuntu
sudo install -m 644 picket-lan-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates
# Fedora, RHEL, AlmaLinux
sudo install -m 644 picket-lan-ca.crt /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust
```

A rotated LAN CA root has to be installed again. Then add the source:

```sh
sudo suricata-update add-source picket https://picket.home.arpa:8444/lists/suricata/all.rules
sudo suricata-update list-sources --enabled
sudo suricata-update
```

Other sources stay as they are. ET Open doesn't have to come from the publisher as well: if it is
listed, `sudo suricata-update disable-source et/open`. `suricata-update` uses it by itself only while
no source is configured. Don't add the source with `--no-checksum`, or every update downloads
the file again.

Run `suricata-update` from a timer. It doesn't ask again within 15 minutes of the last download,
except with `--now`.

## Check it

```sh
sudo suricata-update --now          # "Remote checksum has not changed. Not fetching."
sudo grep -c '^alert' /var/lib/suricata/rules/suricata.rules
sudo suricata -T -S /var/lib/suricata/rules/suricata.rules
```

To compare with the publisher, let `suricata-update` write its rules to another directory, and
compare the enabled SIDs and revisions. With ET Open and no other source, nothing differs, unless
the publisher has a newer version that core hasn't fetched yet:

```sh
ids() { sudo sed -nE 's/^alert.*[ ;]sid: ?([0-9]+);.*rev: ?([0-9]+);.*/\1 \2/p' "$1" | sort; }
sudo suricata-update -D /tmp/publisher -o /tmp/publisher/rules --no-test --no-reload
ids /tmp/publisher/rules/suricata.rules | wc -l    # about 54,000
diff <(ids /tmp/publisher/rules/suricata.rules) <(ids /var/lib/suricata/rules/suricata.rules) && echo same
```

The figures of such a comparison are in
[benchmarks/2258-suricata-rules-parity.md](benchmarks/2258-suricata-rules-parity.md).
