import { useEffect, useState } from "react";
import { ArchiveArrowUp, Download, FingerprintPattern, Router, Globe, MonitorSmartphone, Terminal } from "lucide-react";
import { CopyValue } from "./copy";
import { derFingerprint } from "../src/lib/pem";
import { CREATE_CONTAINER, CREATE_DATA_DIR, offlineCommand, offlineRecoveryCommand, resetListenersCommand, startCoreCommand } from "../src/lib/recovery";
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

export function LanCA({ ctx }: Readonly<{ ctx: Pick<DetailProps, "demo" | "data" | "changed" | "go"> }>) {
  const { demo, data, changed, go } = ctx;
  const ca = demo.ca;
  const [zones, setZones] = useState(ca.zones.join(", "));
  const [review, setReview] = useState(false);
  const [needsDownload, setNeedsDownload] = useState(ca.needsDownload);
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
  );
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
    changed("Sample root download requested");
  }
  return (
    <div className="browser-integration admin-page">
      <section>
        <h2>
          <FingerprintPattern size={16} />
          Root certificate
        </h2>
        <p>
          This offline demo generates inert sample files, not a usable certificate. Obtain and verify the real LAN CA
          root from your running Core instance before trusting it on devices.
        </p>
        {needsDownload && (
          <Note
            severity="warning"
            title="Download the replacement root"
            action={
              <button
                type="button"
                className="text-link"
                onClick={() => {
                  ca.needsDownload = false;
                  setNeedsDownload(false);
                  changed("Replacement root confirmed");
                }}
              >
                I have the root file
              </button>
            }
          >
            Download the replacement root before leaving this page, then confirm once you have saved the file.
          </Note>
        )}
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
          <small>Example SHA-256 fingerprint (sample only)</small>
          {hash && <CopyValue key={hash} value={hash} label="Copy example fingerprint" />}
        </div>
        <SettingsGroup title="Device trust" icon={MonitorSmartphone}>
          <p>
            Do not install demo downloads. On a live Core instance, verify the downloaded root’s SHA-256 fingerprint
            against your running Core over a trusted channel before adding it to device or browser trust stores, and
            check connections before removing a previous root.
          </p>
        </SettingsGroup>
      </section>
      <section>
        <h2>
          <Router size={16} />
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
          <Globe size={16} />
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
              setReview(false);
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
                setReview(false);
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
                setReview(true);
                return;
              }
              ca.version++;
              ca.zones = proposed;
              ca.needsDownload = true;
              setNeedsDownload(true);
              setZones(ca.zones.join(", "));
              setHash("");
              setReview(false);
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

export function Backup({ data }: Readonly<{ data: Data }>) {
  const [container, setContainer] = useState(false);
  const [requested, setRequested] = useState(false);
  const command = offlineRecoveryCommand(container);
  return (
    <div className="browser-integration admin-page">
      <section>
        <h2>
          <ArchiveArrowUp size={16} />
          Instance backup
        </h2>
        <p>
          This offline demo exports an inert JSON summary sample only. A real Core <code>.tar.zst</code> backup is
          unencrypted and carries <code>secrets.key</code>, Core’s identity key, and the LAN CA private key; encrypt it
          at rest (for example with <code>age</code>).
        </p>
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
            setRequested(true);
          }}
        >
          <Download />
          Download sample
        </button>
        <output className="status-text">
          {requested ? "Sample download requested. Check your browser downloads. " : ""}The demo exports a JSON summary.
          Recovery requires a Core archive.
        </output>
      </section>
      <section>
        <h2>
          <Terminal size={16} />
          Offline recovery
        </h2>
        <p>
          Use the release that made the backup, or a later one that upgrades from it. On a fresh host,{" "}
          {container ? (
            <>
              build the image first, as <code>packaging/docker/Dockerfile</code> in Picket&apos;s source code describes. Then
              run <code>{CREATE_DATA_DIR}</code> and <code>{offlineCommand(true, "init")}</code>. <code>docker stop</code>{" "}
              below then says that there is no such container; that is fine.
            </>
          ) : (
            "install the Debian package first."
          )}
        </p>
        <fieldset className="segments" aria-label="Installation">
          {["Systemd", "Docker"].map((name, i) => (
            <button key={name} aria-pressed={container === !!i} onClick={() => setContainer(!!i)}>
              {name}
            </button>
          ))}
        </fieldset>
        <p>
          Replace the example paths{container ? " with full paths, and the image version" : ""}. The service user must be able to read the archive.
        </p>
        <pre>{command}</pre>
        <p>
          <code>recover</code> warns if this host doesn’t have a listener address or TLS file that the backup names:
          then run <code>{resetListenersCommand(container)}</code> before starting Core. If the archive is refused, leave Core stopped,
          check the error output, and fix the archive or release mismatch before retrying — or start the existing
          instance explicitly if you decide not to restore.
        </p>
        <pre>{startCoreCommand(container)}</pre>
        {container && (
          <>
            <p>On a fresh host there is no container to start yet. Create it instead:</p>
            <pre>{CREATE_CONTAINER}</pre>
          </>
        )}
        <p>
          Check the service logs after startup; if the first start fails before confirming, Core exits 1 and the next
          compatible start automatically rolls back to the previous instance. Recovery replaces the instance identity
          and LAN CA, keeps the current admin password and matching gateway state, and starts with empty query logs and
          charts.
        </p>
      </section>
    </div>
  );
}
