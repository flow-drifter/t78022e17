import { dohUrl, edgeOrigin, type EncryptedDns } from "../src/features/network/edge-dns";
import type { ReactNode } from "react";
import { CopyValue } from "./copy";

export function EdgeAddresses({
  dns,
  loading,
  example = false,
}: Readonly<{ example?: boolean } & ({ dns: EncryptedDns; loading?: undefined } | { dns?: undefined; loading: ReactNode })>) {
  const origin = dns && edgeOrigin(dns);
  const url = dns && dohUrl(dns);
  return (
    <>
      <div className="subscription extension-address">
        <strong>{example ? "Example Edge API URL" : "Edge API URL"}</strong>
        <p>
          {example
            ? "These examples use demo settings. Get your addresses from the live console."
            : "Paste this address into the Picket extension’s Edge API URL field."}
        </p>
        {origin ? <CopyValue key={origin} label="Copy Edge API URL" value={origin} /> : loading}
      </div>
      <div className="subscription extension-address">
        <strong>{example ? "Example DoH URL" : "DoH URL"}</strong>
        <p>For DNS over HTTPS in browsers and other DNS clients.</p>
        {url ? <CopyValue key={url} label="Copy DoH URL" value={url} /> : loading}
      </div>
    </>
  );
}
