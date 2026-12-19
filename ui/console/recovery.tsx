import { useEffect, useState } from "react";
import { ArchiveArrowUp, Download, FingerprintPattern, Router, Globe, MonitorSmartphone, Terminal } from "lucide-react";
import { CopyValue } from "./copy";
import { derFingerprint } from "../src/lib/pem";
import { GatewayLabel, Note, SettingsGroup } from "./shared";
import type { DetailProps } from "./inventory";
import type { Data } from "./model";

// Like the network demo, the offline console only exports inert stand-ins.
export function saveFile(name: string, content: BlobPart, type: string) {
  const anchor = document.createElement("a");
  anchor.href = URL.createObjectURL(new Blob([content], { type }));
  anchor.download = name;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(anchor.href), 1000);
}

function validateLanCaZones(proposed: string[], outside: string | undefined, edgeDnsName?: string) {
  if (!proposed.length) return "Enter at least one permitted zone, such as home.arpa.";
  const invalid = proposed.some(
    (z) => z.length > 253 || !z.includes(".") || z.split(".").some((part) => !/^([a-z0-9][a-z0-9-]{0,61})?[a-z0-9]$/.test(part)),
  );
  if (invalid) return "Enter DNS zones such as home.arpa.";
  if (outside) return "Keep a permitted zone for " + outside + " or change the hostname in Administration first.";
  if (proposed.includes(edgeDnsName ?? "")) return "The encrypted DNS hostname cannot be a zone itself.";
  return "";
}

function gatewayCertStatus(online: boolean, caVersion: number) {
  if (online) return "Current root";
  return caVersion > 1 ? "Awaiting connection" : "Offline";
}

function rotateButtonLabel(review: boolean, changedZones: boolean) {
  if (review) return "Replace root";
  return changedZones ? "Review changes" : "Rotate root";
}

export function LanCA({ ctx }: { ctx: Pick<DetailProps, "demo" | "data" | "changed" | "go"> }) {
  const { demo, data, changed, go } = ctx;
  const ca = demo.ca;
  const [zones, setZones] = useState(ca.zones.join(", "));
  const [review, confirm] = useState(false);
  const [hash, setHash] = useState("");
  const bytes = `Picket preview root ${ca.version} for ${ca.zones.join(", ")}. Sample only.`;
  useEffect(() => {
    let current = true;
    void derFingerprint(new TextEncoder().encode(bytes)).then((f) => {
      if (current) setHash(f ?? "");
    });
    return () => {
      current = false;
    };
  }, [bytes]);
  const proposed = Array.from(
    new Set(
      zones
        .toLowerCase()
        .split(/[\s,]+/)
        .map((z) => z.replace(/\.$/, ""))
        .filter(Boolean),
    ),
  ).sort((a, b) => a.localeCompare(b));
  const { web, edge_dns } = data.settings.settings;
  const names = [...(web?.names ?? []), ...(edge_dns?.name ? [edge_dns.name] : [])];
  const outside = names.find((name) => !proposed.some((zone) => name.endsWith("." + zone)));
  const changedZones = proposed.join() !== ca.zones.join();
  const issue = validateLanCaZones(proposed, outside, edge_dns?.name);
  function download(crt: boolean) {
    if (crt) saveFile("picket-demo-ca.crt", bytes, "application/x-x509-ca-cert");
    else
      saveFile(
        "picket-demo-ca.pem",
        "-----BEGIN CERTIFICATE-----\n" + btoa(bytes).replace(/.{64}/g, "$&\n") + "\n-----END CERTIFICATE-----\n",
        "application/x-pem-file",
      );
    ca.needsDownload = false;
    changed("Sample root downloaded");
  }
  return (
    <div className="browser-integration admin-page">
      <section>
        <h2>
          <FingerprintPattern />
          Root certificate
        </h2>
        <p>Trust this root on devices that use Picket’s HTTPS, DoH or DoT services. Demo downloads are inert samples.</p>
        {ca.needsDownload && <Note severity="warning">Download the replacement root before leaving this page.</Note>}
        <div className="row">
          <button className="action primary" onClick={() => download(true)}>
            <Download />
            Download CRT
          </button>
          <button className="action secondary" onClick={() => download(false)}>
            Download PEM
          </button>
        </div>
        <div className="subscription">
          <small>SHA-256 fingerprint</small>
          {hash && <CopyValue key={hash} value={hash} label="Copy fingerprint" />}
        </div>
        <SettingsGroup title="Device trust" icon={MonitorSmartphone}>
          <p>
            Compare the downloaded root’s fingerprint with this value before installing it. Add the root to each device’s trusted
            certificates and any separate browser trust store. Check the connection before removing a previous root.
          </p>
        </SettingsGroup>
      </section>
      <section>
        <h2>
          <Router />
          Gateway certificates
        </h2>
        <p>{edge_dns?.name ? "DoH and DoT · " + edge_dns.name : "Encrypted DNS is off."}</p>
        {edge_dns?.name && data.edges.map((e) => (
          <a key={e.id} className="admin-line" {...go.link("unifi", e.gatewayId)}>
            <GatewayLabel data={data} edge={e.id} />
            <span className={e.online ? "green" : "muted"}>
              {gatewayCertStatus(e.online, ca.version)}
            </span>
          </a>
        ))}
      </section>
      <section>
        <h2>
          <Globe />
          Permitted zones
        </h2>
        <p>Changing the zones replaces the root certificate.</p>
        <label className="field">
          <input
            data-unsaved={changedZones || undefined}
            aria-label="Permitted zones"
            value={zones}
            onChange={(e) => {
              setZones(e.target.value);
              confirm(false);
            }}
          />
        </label>
        {issue && (
          <div role="alert"><Note severity="warning" title="Check permitted zones">{issue}</Note></div>
        )}
        {review && (
          <Note severity="warning">
            Picket will reissue the console and gateway certificates. Devices will need the new root to reconnect. Offline
            gateways will update when they reconnect.
          </Note>
        )}
        <div className="row">
          {(review || changedZones) && (
            <button
              className="action"
              onClick={() => {
                setZones(ca.zones.join(", "));
                confirm(false);
              }}
            >
              Cancel
            </button>
          )}
          <button
            className={"action " + (review ? "primary" : "secondary")}
            disabled={!!issue}
            onClick={() => {
              if (!review) {
                confirm(true);
                return;
              }
              ca.version++;
              ca.zones = proposed;
              ca.needsDownload = true;
              setZones(ca.zones.join(", "));
              setHash("");
              confirm(false);
              changed("Demo root replaced");
              document.querySelector(".admin-page")?.scrollTo(0, 0);
            }}
          >
            {rotateButtonLabel(review, changedZones)}
          </button>
        </div>
      </section>
    </div>
  );
}

export function Backup({ data }: { data: Data }) {
  const [container, setContainer] = useState(false);
  const [saved, setSaved] = useState(false);
  const command = container
    ? `docker stop picket-core
docker run --rm -v <data-dir>:/var/lib/picket-core -v /path/to/backup.tar.zst:/backup.tar.zst:ro picket-core:<version> recover --data-dir /var/lib/picket-core --archive /backup.tar.zst
docker start picket-core`
    : `sudo systemctl stop picket-core
sudo -u picket-core picket-core recover --data-dir /var/lib/picket-core --archive /path/to/backup.tar.zst
sudo systemctl start picket-core`;
  return (
    <div className="browser-integration admin-page">
      <section>
        <h2>
          <ArchiveArrowUp />
          Instance backup
        </h2>
        <p>A core backup contains the instance identity, LAN CA, configuration and secrets. Store it securely.</p>
        <button
          className="action primary"
          onClick={() => {
            const sample = {
              preview: true,
              created: new Date().toISOString(),
              counts: {
                profiles: data.profiles.length,
                feeds: data.feeds.length,
                bundles: data.bundles.length,
                edges: data.edges.length,
              },
            };
            saveFile("picket-backup-preview.json", JSON.stringify(sample, null, 2), "application/json");
            setSaved(true);
          }}
        >
          <Download />
          Download sample
        </button>
        <output className="status-text">
          {saved ? "Sample downloaded. " : ""}The demo exports a JSON summary. Recovery requires a core archive.
        </output>
      </section>
      <section>
        <h2>
          <Terminal />
          Offline recovery
        </h2>
        <p>
          Use a release with the same database version. On a fresh host, run <code>picket-core init</code> first.
        </p>
        <fieldset className="segments" aria-label="Installation">
          {["Systemd", "Docker"].map((name, i) => (
            <button key={name} aria-pressed={container === !!i} onClick={() => setContainer(!!i)}>
              {name}
            </button>
          ))}
        </fieldset>
        <p>
          Replace the example paths{container ? " and image version" : ""}. The service user must be able to read the archive.
        </p>
        <pre>{command}</pre>
        <p>
          Check the service logs after startup. Recovery replaces the instance identity and LAN CA, keeps the current admin
          password and starts with empty query logs and charts.
        </p>
      </section>
    </div>
  );
}
