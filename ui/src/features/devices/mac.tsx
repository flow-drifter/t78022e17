import { normalizeMac } from "@/components/patterns/inputs";
import { Badge } from "@/components/ui/badge";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

// What a MAC address says about a device.

/** UniFi's wording for a private (locally administered) MAC (core.md §12). */
export const PRIVATE_MAC_TEXT =
  "This device uses a private MAC address. Profile, allow and firewall settings may not stay assigned if the address changes.";

export { normalizeMac };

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

/** An IP address as a device key (logs/query.rs: a device the edges key by its address). A MAC address has the same letters: ask `sourceAddressOf` which of the two a key is. */
export const isAddressKey = (key: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(key) || (key.includes(":") && /^[0-9a-f:.]+$/i.test(key));

/**
 * The source address a device key is, or null for a device the edges identified. Core keys a record
 * by its device's MAC address and, where the edge saw none, by the address it came from
 * (`coalesce(device, client_ip)`: the top devices and a trial's all use that
 * key). Such a device has no page: the query log's Source address filter finds its queries.
 */
export const sourceAddressOf = (key: string): string | null => (!normalizeMac(key) && isAddressKey(key) ? key : null);
