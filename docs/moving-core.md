# Moving Core, or linking an edge to another Core

An edge is linked to one Core by two things: Core's address, and Core's key. The key shows that it is
still the same Core. So there are two cases:

- **[The same Core at a new address](#the-same-core-at-a-new-address):** it got another IP address, or
  you restored its backup on another machine. The gateway goes on filtering. DNS is away for a few
  seconds while the edge restarts.
- **[Another Core](#another-core):** a new installation with a key of its own. **DNS filtering stops**, and DNS
  may stop altogether, until you have set the UniFi controller and the profiles in the new Core.

Run the `picket-edge` commands as root on the gateway, for example over SSH.

## The same Core at a new address

1. In Core's console, look at **Administration → HTTPS and DNS → Advertised addresses**. These are the
   addresses at which your devices reach Core.
   - If the list is empty, leave it empty. Only if Core will run in a container with published ports, or
     behind another port forward, enter the old address and the new one: the new one is that of the
     machine whose ports are forwarded.
   - If it lists addresses, add the new one, and leave the old one in for now.
2. Look at **Administration → Core ports and binds**. If a bind address is set there, Core answers only at
   that address. Clear the fields, or Core can't start at the new address, or the edge can't reach it. Core
   then answers on every address of its machine, so check that machine's firewall first. You can set the new
   address there after the move. If metrics are on, also clear **Settings → Metrics endpoint → Metrics bind
   address**.
3. If Core moves to another machine, move its data now. In the old Core's console, open
   **Manage → Backup and recovery**, download a backup, and copy the commands to restore it. Then stop the
   old Core for good, as two Cores with the same key must not run at the same time, and restore the
   backup on the new machine. If Core stays on its machine, change the machine's address now and restart
   Core.
4. If Core is in a network behind this gateway, change its new address in the UniFi firewall rule that
   lets Core reach its own DNS servers
   ([Core behind the gateway](unifi-dns-redirection.md#administrator-dohdot-bypass-rules)).
5. Give the edge the new address, then restart it:

   ```sh
   /data/picket/bin/current/picket-edge setup --core https://<new IP address>:7443
   systemctl restart picket-edge.service
   ```

   7443 is the port for edges unless you changed it in Core. `setup` sees that it is the same Core and
   asks nothing. If it does ask whether to trust a key, then
   something else answers at that address: say no, and check the address and the backup.
6. If **Advertised addresses** lists the old address, open the console at the new address and remove the old
   one. Until then, devices that look for Core by its name may be sent to the old address.

**If the console answers `unknown Host` at the new address,** that address is missing from **Advertised
addresses** (step 1). **If Core doesn't start,** or nothing answers at the new address and the firewall of Core's
machine isn't the reason, it may still have the old bind address (step 2). One command helps with both. Stop
Core, and run it with the new address and any other address you want to keep, separated by commas. If
you restored a backup, run it after `recover` and before you start Core. If Core has already failed to start with
the backup, let it start once more, which brings back what was there before; then stop it, and run `recover`
again first. With the Debian package:

```sh
sudo -u picket-core picket-core reset-listeners --data-dir /var/lib/picket-core --web-addresses <new IP address>
```

In a container, with the data folder and the version of your Core:

```sh
docker run --rm --network host -v <data-dir>:/var/lib/picket-core picket-core:<version> \
  reset-listeners --data-dir /var/lib/picket-core --web-addresses <new IP address>
```

It also puts these settings back to their defaults: Core's names, the web ports, the HTTPS certificate (Core
uses its own again), metrics and downloads over plain HTTP (both off). Core then listens on every address of
its machine. The port for edges stays. The command prints the ports; start Core and set again what you had
changed. More is in [Reaching core through NAT or a port
forward](../README.md#reaching-core-through-nat-or-a-port-forward-containers-wsl) and
[Isolating Core services](../README.md#isolating-core-services).

The gateway stays registered in Core, and there is nothing to approve. Only if the backup is older than
the gateway's registration, approve the gateway again: **UniFi Devices → New gateway**.

**If nobody does this,** the gateway goes on filtering for a while with what it has stored. But Core must
renew its list of who may use DNS. By default the list is good for about 24 hours after the last time
the gateway read UniFi and could tell Core. Then the edge refuses all DNS until it reaches Core again. So
give Core's machine a fixed IP address.

## Another Core

Plan an interruption. Between steps 1 and 6 nothing is filtered, and some or all devices have no DNS.

Before you start, open the consoles of both Cores by IP address, `https://<IP address of Core>:8443`:
names such as `picket.home.arpa` stop working with DNS. Keep this guide open too.

1. Stop the edge. From here on, networks that use Picket have no DNS:

   ```sh
   systemctl stop picket-edge.service
   ```

2. Remove what the edge made in UniFi. This has to come before step 3, as the edge still knows the
   login for UniFi from the old Core. The first command only shows what it would remove:

   ```sh
   /data/picket/bin/current/picket-edge cleanup-unifi
   /data/picket/bin/current/picket-edge cleanup-unifi --yes
   ```

   It also tells the old Core. If that one is gone, the warning about it doesn't matter. A little later,
   usually within seconds, the gateway's own DNS answers again, without filtering. Devices that ask over
   IPv6 may still get no answer. If `picket-unifi-guard` runs on the gateway and enforces its rules, the
   gateway's own DNS doesn't work either.

   The command may name rules that it won't delete, because somebody changed them or the edge doesn't
   know them. Delete those in UniFi if they send DNS to this gateway's edge or block DNS.

   The groups and tags in UniFi that begin with `Picket:Default:` or `Picket:Allow:` stay, with the devices
   in them. The new Core uses them too: a device in `Picket:Default:kids` gets the new Core's profile with
   the ID `kids`, and one in `Picket:Default:none` still gets no ordinary DNS. To start without them, add
   `--include-profile-objects` to both commands, which deletes them.
3. Link the edge to the new Core. Compare the key it shows with the one in the new Core's console
   (**UniFi Devices → New gateway**), or with what this prints on Core's
   machine: `sudo -u picket-core picket-core identity`
   ([for a container](../README.md#commands-on-cores-host), see the README):

   ```sh
   /data/picket/bin/current/picket-edge setup --core https://<IP address of the new Core>:7443
   systemctl start picket-edge.service
   ```

4. In the new Core's console, open **UniFi Devices → New gateway** and approve the gateway under
   **Pending keys**. The fingerprint there must be the one that `setup` printed as this edge's key.
5. On the **Settings** tab of the gateway's page, set the UniFi controller. If the new Core is in a network
   behind this gateway, [first create its firewall rule](unifi-dns-redirection.md#administrator-dohdot-bypass-rules).
6. In **Networks**, choose a profile for each network. A network without one has no DNS as soon as the
   controller is connected. [Connecting UniFi Network](unifi-controller.md#first-connection) describes
   steps 5 and 6 in full.
7. Devices that use Picket's encrypted DNS (DoH or DoT) trust the old Core's certificates. Install the new
   Core's root certificate on them (**LAN CA** in the console), and check that the DNS name they use is
   still the right one. Until then they have no DNS.

If the old Core still runs, delete the gateway there.

**If you left out step 2,** the old rules in UniFi still send DNS to the edge, and the edge refuses all
of it once it is approved. Finish steps 5 and 6. **Networks** then shows a conflict for each network with
such a rule. In UniFi, delete the NAT rules for those networks whose names start with `PicketEdge:DNS:`.
The edge makes its own the next time it reads UniFi, by default within five minutes.
