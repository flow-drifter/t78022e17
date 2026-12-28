/** The help of settings that several forms have. */
export const FIELD_HELP = {
  format:
    "How the list is written. Adblock: rules such as ||example.org^. Hosts: an address and a name on each line. Plain: one name, address or range on each line. Suricata: IDS rules. MISP: a warninglist in JSON.",
  domainsAs:
    "What a line with only a name covers: that name alone, or everything below it as well. Rules that say it themselves, such as ||example.org^, keep their meaning.",
  category: "What the feed is about. Profiles use it to choose which matches raise an alert, and it is shown beside each match.",
  redirects:
    "Hosts lines that map a name to an address, and $dnsrewrite rules that return records. Keep lets the list answer names with addresses no upstream sent. Drop leaves those rules out.",
  clientRules: "Rules with $client or $ctag, which apply to some clients only. Drop leaves them out.",
  browserChanges:
    "Browser rules that add scripts or styles, change requests and responses, or make browser exceptions. Drop leaves them out.",
  proxy: "Sends the requests through this proxy. It must be reachable from Picket Core.",
  trustStore:
    "The certificate authorities Picket accepts for this server. Choose a store of your own when the server's certificate comes from a private authority.",
} as const;
