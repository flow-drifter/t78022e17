# Removing the edge from a gateway

One command takes the edge off a UniFi gateway, with what it made in UniFi and on access points.
Run it as root on the gateway:

```sh
/data/picket/bin/current/picket-edge-update uninstall        # shows what it would remove
/data/picket/bin/current/picket-edge-update uninstall --yes  # removes it
```

Without `--yes` it changes nothing. It asks the UniFi controller what is there, but doesn't
connect to the access points.

## What clients use for DNS afterwards

The DNS server their network gives them. For most networks that is the gateway, where UniFi's own
resolver answers, without filtering. Devices set to one of Picket's DoH or DoT names need another
DNS setting.

If `picket-unifi-guard` is installed on the gateway itself and enforces its rules, it blocks what
UniFi's own resolver forwards, so uninstalling stops before any change. Give clients an outside DNS
server first and add `--ignore-gateway-guard`, or remove the guard as
[its README](../apps/picket-unifi-guard/README.md) says.

## What it does, in order

1. `picket-edge-helper dns-bypass on`: clients' DNS goes past the redirects in UniFi to the
   gateway's own resolver, so DNS doesn't stop with the edge.
2. Stops the edge, which would put back what the next steps remove.
3. `picket-edge cleanup-unifi --yes --include-profile-objects`: the firewall policies, NAT rules,
   and the `Picket:Default:` and `Picket:Allow:` groups and tags of Core's profiles, with their
   members. `--keep-profile-objects` keeps the groups and tags, for a later reinstall.
   It then tells Core which NAT rules UniFi no longer lists, so that Core forgets them.
4. `picket-edge remove-ap-guards --yes`: on each access point the edge put `picket-unifi-guard` on,
   the guard's own `uninstall` over SSH, then `/data/picket-unifi-guard`. The access point must be
   connected, still adopted as the same device, and have the SSH host key and the certificate the
   edge recorded: a guard somebody else installed there stays. The guard turned Bluetooth off, and
   it stays off until the access point is restarted; uninstalling restarts nothing. An access point
   that needed the guard once, and that the edge couldn't clean since, is named here too.
5. `picket-edge-helper wait-redirects-gone`: UniFi takes deleted redirects out of the kernel a little
   later: usually within seconds, but after several minutes when a firewall, such as
   `picket-unifi-guard`, drops what UniFi asks its cloud first. If a redirect is still there after
   4 minutes, uninstalling stops, with the bypass in place. Run it again later to finish.
   `--ignore-unifi-errors` doesn't skip this step, because without the bypass DNS would stop on a
   network whose redirect still points to the edge.
   Then `picket-edge-helper remove`: Picket's firewall rules, chains and ipsets, the bypass included.
6. The `picket-edge*` units, and the owner and mode of `/run/xtables.lock`.
7. Picket's directory on the SSD, `/data/picket`, and the accounts `picket` and `picket-helper`.

Then delete the edge in Core, and its API key in UniFi. If you delete it in Core first, Core no longer
takes the edge's word that its NAT rules are gone.

## What it leaves

It names each of these in its output:

- A `picket-unifi-guard` on the gateway itself, and then the account `picket`, which that guard
  exempts.
- A directory that isn't plainly this edge's: a link, one with something mounted on or in it, one
  that belongs to another account, or an SSD directory with another gateway's `.picket-ssd`.
- Anything else in `/data/picket`, masks and drop-ins of the units, and accounts with other IDs.
- UniFi rules the edge doesn't track, or that somebody took over, for example by removing
  Picket's prefix.

## When a step fails

It stops, says why, and keeps the edge's units and data: the stored keys are needed to try again.
Clients' DNS meanwhile goes to the gateway's own resolver, unfiltered. Fix the cause and run the
same command again; it finishes what is left, and changes nothing once all is gone. After the
units are gone it can also be run from an unpacked release.

| Problem | What to do |
|---|---|
| UniFi doesn't answer | Try again later. If the stored API key no longer works, run `/data/picket/bin/current/picket-edge cleanup-unifi --yes --include-profile-objects --api-key-file <file>` by hand, then uninstall with `--ignore-unifi-errors`. A `PicketEdge:` NAT rule left in UniFi stops DNS on its network until it is deleted there. Access points need the key too: clean them by hand as below, then add `--ignore-ap-errors` |
| Core can't be told which NAT rules are gone, or still lists some | Uninstalling goes on, and Core keeps those rows under outstanding cleanup. Check in UniFi that the rules are gone, delete the edge in Core, then dismiss the rows on Core's Networks page |
| UniFi hasn't dropped a redirect yet | Wait a few minutes and run the same command again. If a rule stays, delete the `PicketEdge:` NAT rule in UniFi. If every rule it names belongs to another DNS server on this gateway, go on with `--ignore-redirects` |
| The edge's data directory can't be opened | Mount its drive. If the data is gone, check UniFi and the access points by hand and give both flags, `--ignore-unifi-errors --ignore-ap-errors` |
| A NAT rule or firewall policy stays that Picket won't delete | Look at it in UniFi, by the name in the message. Delete it if it sends DNS to this edge or blocks DNS; if it only looks like Picket's, go on with `--ignore-unifi-errors` |
| An access point can't be cleaned | Connect it and try again, or go on with `--ignore-ap-errors` and clean it by hand |
| The SSD isn't mounted | Mount it, or run `/data/picket/bin/current/picket-edge setup --ssd-dir none` to leave Picket's data on it |
| You want to keep Picket after all | Run `/data/picket/bin/current/picket-edge-update install`, then `/data/picket/bin/current/picket-edge-helper dns-bypass off` |

By hand, on an access point (over SSH, as root):

```sh
/data/picket-unifi-guard/picket-unifi-guard uninstall && rm -rf /data/picket-unifi-guard
```

Bluetooth comes back once the access point is restarted.
