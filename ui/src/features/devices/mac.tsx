import { normalizeMac, normalizeMacKey } from "@/components/patterns/inputs";
import { SafeText } from "@/components/patterns/text";
import { Badge } from "@/components/ui/badge";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import type { ClientDef, SeenDevice } from "@/api/types";

// What a MAC address says about a device, and how a seen device becomes a client entry.

/** UniFi's wording for a private (locally administered) MAC (core.md §12). */
export const PRIVATE_MAC_TEXT =
  "This device uses a private MAC address. Profile, allow and firewall settings may not stay assigned if the address changes.";

export { normalizeMac, normalizeMacKey };

/** A locally administered MAC: bit 0x02 of the first byte. */
export function isPrivateMac(mac: string): boolean {
  const m = normalizeMac(mac);
  if (!m) return false;
  return (parseInt(m.slice(0, 2), 16) & 0x02) !== 0;
}

/** Hyper-V's prefix `00:15:5d`: a virtual adapter of the host or a VM. */
export function isHyperVMac(mac: string): boolean {
  return normalizeMac(mac)?.startsWith("00:15:5d") ?? false;
}

export function MacBadges({ mac }: { mac: string }) {
  return (
    <>
      {isPrivateMac(mac) && (
        <Tooltip>
          <TooltipTrigger asChild>
            <Badge variant="warning" tabIndex={0}>
              private MAC
            </Badge>
          </TooltipTrigger>
          <TooltipContent>{PRIVATE_MAC_TEXT}</TooltipContent>
        </Tooltip>
      )}
      {isHyperVMac(mac) && (
        <Tooltip>
          <TooltipTrigger asChild>
            <Badge variant="outline" tabIndex={0}>
              Hyper-V
            </Badge>
          </TooltipTrigger>
          <TooltipContent>A Hyper-V virtual adapter, of the host or a VM.</TooltipContent>
        </Tooltip>
      )}
    </>
  );
}

export function MacList({ macs }: { macs: string[] }) {
  if (macs.length === 0) return <span className="text-muted-foreground">—</span>;
  return (
    <span className="flex flex-col gap-0.5">
      {macs.map((m) => (
        <span key={m} className="flex flex-wrap items-center gap-1">
          <SafeText mono>{m}</SafeText>
          <MacBadges mac={m} />
        </span>
      ))}
    </span>
  );
}

/** What core says a MAC in a device's `macs` that isn't its own is (logs/query.rs `Device`, core c58ba80). */
export const SEEN_AT_ADDRESS_TEXT =
  "Logged at this device's address, by the edge that saw it last: maybe another device's (a shared address, or one handed on by DHCP), so it isn't taken as this device's MAC.";

/**
 * A seen device's MACs (core 07acc1c `Device`: only MACs core currently knows): its own (`mac`:
 * the key when it is a MAC; for a device keyed by a client name, the first of the MACs of the
 * client entry with that name now) with the private-MAC and Hyper-V marks. `mac` is null for a
 * device keyed by a client name no entry has now or whose entry lists no MACs (no `macs` either:
 * nothing is inferred), and for an address-keyed device, whose `macs` are only what was logged at
 * its address, which may be another device's: they show as such, without the marks that would
 * speak for this device.
 */
export function DeviceMacs({ device }: { device: Pick<SeenDevice, "mac" | "macs"> }) {
  if (device.mac !== null && device.mac !== undefined) return <MacList macs={device.macs} />;
  if (device.macs.length === 0) return <span className="text-muted-foreground">—</span>;
  return (
    <span className="flex flex-col gap-0.5">
      {device.macs.map((m) => (
        <span key={m} className="flex flex-wrap items-center gap-1">
          <SafeText mono className="text-muted-foreground">
            {m}
          </SafeText>
          <Tooltip>
            <TooltipTrigger asChild>
              <Badge variant="outline" tabIndex={0}>
                seen at its address
              </Badge>
            </TooltipTrigger>
            <TooltipContent>{SEEN_AT_ADDRESS_TEXT}</TooltipContent>
          </Tooltip>
        </span>
      ))}
    </span>
  );
}

/** An IP address as a device key (logs/query.rs: a device the edges key by its address). A MAC address has the same letters: ask `sourceAddressOf` which of the two a key is. */
export const isAddressKey = (key: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(key) || (key.includes(":") && /^[0-9a-f:.]+$/i.test(key));

/**
 * The source address a device key is, or null for a device the edges identified. Core keys a
 * record by its device (its MAC address, or its client entry's name) and, where the edge could
 * tie the query to none, by the address it came from (`coalesce(device, client_ip)`: the seen
 * devices, a profile's devices and a trial's all use that key). Such a key is still a device's:
 * it has a device page like any other.
 */
export const sourceAddressOf = (key: string): string | null => (!normalizeMacKey(key) && isAddressKey(key) ? key : null);

/**
 * "Add as client" for a seen device (only those no client names): by its MAC when the edges keyed
 * it by that MAC, else by its addresses. Never by a MAC logged at the device's address (an
 * address-keyed device's `macs`): it may be another device's, and a client entry's MACs are
 * authoritative, so pinning it would move that other device into the new client. A device keyed
 * by a client name no entry has now (core 07acc1c: no `mac`, nothing inferred) is offered under
 * that name, so its history goes on under it.
 */
export function newClientOf(dev: SeenDevice): Partial<ClientDef> {
  const own = normalizeMacKey(dev.key);
  const formerName = !own && !isAddressKey(dev.key) && !dev.addresses.includes(dev.key) ? dev.key : "";
  const name = dev.name ?? dev.dhcp_name ?? dev.ptr ?? formerName;
  return own && dev.mac === own ? { name, macs: [own], source_ips: [] } : { name, macs: [], source_ips: dev.addresses };
}

/** The name a seen device is shown by: its client's, else what the network called it, else its key. */
export function deviceLabel(d: Pick<SeenDevice, "client" | "name" | "dhcp_name" | "ptr" | "key">): string {
  return d.client ?? d.name ?? d.dhcp_name ?? d.ptr ?? d.key;
}
