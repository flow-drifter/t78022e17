// Picket's own lists in the demo, with the rules Core gives them (config/picket.rs).
import type { PicketRule } from "../src/api/types";

type Rule = Pick<PicketRule, "id" | "rule" | "about">;

export const PICKET_RULES: Readonly<Record<string, readonly Rule[]>> = {
  "picket--allow": [
    { id: "nat64-discovery", rule: "|ipv4only.arpa^", about: "Phones and computers look this name up to find out whether the network has NAT64. Address lists such as FireHOL level 1 block its answers." },
  ],
  "picket--block": [
    { id: "firefox-dns-over-https", rule: "||use-application-dns.net^$dnsrewrite=NXDOMAIN;;", about: "Asks Firefox not to turn on its own encrypted DNS by itself, which would go past Picket." },
    { id: "icloud-private-relay", rule: "||mask.icloud.com^$dnsrewrite=NXDOMAIN;;", about: "Asks Apple devices not to use iCloud Private Relay, which would go past Picket." },
    { id: "icloud-private-relay-h2", rule: "||mask-h2.icloud.com^$dnsrewrite=NXDOMAIN;;", about: "The second name that Apple devices use for iCloud Private Relay." },
  ],
  "picket--lookup-exclude": [
    { id: "local", rule: "||local^", about: "Names of devices on the local network (mDNS)." },
    { id: "lan", rule: "||lan^", about: "Names that many routers give local devices." },
    { id: "arpa", rule: "||arpa^", about: "Lookups of a name by its address, local ones included." },
    { id: "home-arpa", rule: "||home.arpa^", about: "The domain reserved for home networks." },
  ],
};
