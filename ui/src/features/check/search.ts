// `/check` URL state: the name, the query type and the profile it is checked for. A link from a
// record, an alert or a device fills them in, so the check can be shared and reopened.
import { searchText } from "@/lib/time-range";
import { isIpAddress } from "@/features/network/addresses";
import { isAddress, wireName } from "./preview";

/** The query types offered. Core's Explain takes any type name; these are the ones people ask about. */
export const QTYPES = ["A", "AAAA", "HTTPS", "CNAME", "MX", "TXT", "SRV", "PTR"] as const;

export interface CheckSearch {
  name?: string;
  qtype?: string;
  profile?: string;
  /** The client entry whose name and tags rules can ask for ($client, $ctag). */
  client?: string;
  /** The source address rules limited to an address or range look at ($client=192.168.1.0/24). */
  address?: string;
}

export function parseCheckSearch(s: Record<string, unknown>): CheckSearch {
  const qtype = searchText(s.qtype, 16)?.toUpperCase();
  const name = searchText(s.name, 1024);
  const address = searchText(s.address, 64);
  return {
    // In the form it has in a request, as the form's Check puts it there; what is no name stays as written, and the page says so.
    name: name === undefined ? undefined : isAddress(name) ? name : (wireName(name) ?? name),
    qtype: qtype && /^[A-Z0-9]+$/.test(qtype) && qtype !== "A" ? qtype : undefined,
    profile: searchText(s.profile, 128),
    client: searchText(s.client, 256),
    address: address && isIpAddress(address) ? address : undefined,
  };
}
