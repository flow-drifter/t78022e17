import { dohUrl, edgeOrigin, type EncryptedDns } from "../src/features/network/edge-dns";
import { CopyValue } from "./copy";

export function EdgeAddresses({ dns, example = false }: Readonly<{ dns: EncryptedDns; example?: boolean }>) {
  const origin = edgeOrigin(dns);
  const url = dohUrl(dns);
  return (
    <>
      <div className="subscription extension-address">
        <strong>{example ? "Example Edge API URL" : "Edge API URL"}</strong>
        <p>
          {example
            ? "These examples use demo settings. Get your addresses from the live console."
            : "Paste this address into the Picket extension’s Edge API URL field."}
        </p>
        <CopyValue key={origin} label="Copy Edge API URL" value={origin} />
      </div>
      <div className="subscription extension-address">
        <strong>{example ? "Example DoH URL" : "DoH URL"}</strong>
        <p>For DNS over HTTPS in browsers and other DNS clients.</p>
        <CopyValue key={url} label="Copy DoH URL" value={url} />
      </div>
    </>
  );
}
