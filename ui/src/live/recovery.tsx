import { useEffect, useMemo, useRef, useState } from "react";
import {
  ArchiveArrowUp,
  Download,
  FingerprintPattern,
  Globe,
  History,
  MonitorSmartphone,
  Router,
  Terminal,
} from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { download, saveBlob } from "@/api/http";
import {
  RotationAnswerLost,
  StaleRoot,
  StaleSettings,
  isCoreUnavailable,
  useInstanceRecovery,
  useRotateLanca,
  useSettings,
} from "@/api/queries/core";
import type { ListenerCertState, ListenerCertView, RecoveryOperation, SettingsView } from "@/api/types";
import { formatBytes } from "@/lib/format";
import { isDnsLabel } from "@/lib/ids";
import { isIpAddress } from "@/lib/ip";
import { derFingerprint, rootCertificate, type RootCertificate } from "@/lib/pem";
import { offlineRecoveryCommand } from "@/lib/recovery";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "../../console/copy";
import { FactList, Note, SettingsGroup, State } from "../../console/primitives";
import type { Go } from "../../console/routes";
import { timestamp } from "../../console/time";
import { SettingsConflictBanner, computeNextConsoleOrigin, normalizeBrowserHost } from "./administration";
import { corePortDefaults } from "./defaults";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

function normalizeZonesInput(raw: string): string[] {
  const out: string[] = [];
  for (const part of raw.split(/[\s,]+/)) {
    const z = part.trim().toLowerCase().replace(/\.$/, "");
    if (z && !out.includes(z)) out.push(z);
  }
  return out;
}

function sameZonesList(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const sa = [...a].toSorted((x, y) => x.localeCompare(y));
  const sb = [...b].toSorted((x, y) => x.localeCompare(y));
  return sa.every((v, i) => v === sb[i]);
}

function isUnderZone(name: string, zone: string): boolean {
  return name === zone || name.endsWith(`.${zone}`);
}

function validateZonesDraft(proposed: readonly string[], view: SettingsView): string {
  if (proposed.length === 0) {
    return "Enter at least one permitted zone, such as home.arpa.";
  }
  for (const z of proposed) {
    if (z.length > 253 || !z.split(".").every(isDnsLabel)) {
      return `Zone "${z}" is not a valid DNS zone (for example, home.arpa or lan).`;
    }
  }
  const stored = new Set(view.stored);
  const webNames = view.settings.web?.names ?? [];
  const edgeDnsStored = stored.has("edge_dns.name");
  const edgeDns = edgeDnsStored
    ? (view.settings.edge_dns?.name?.trim().toLowerCase().replace(/\.$/, "") ?? "")
    : "";
  const inUse = [...webNames, ...(edgeDns ? [edgeDns] : [])];
  const orphan = inUse.find((n) => !proposed.some((z) => isUnderZone(n, z)));
  if (orphan) {
    return `Keep a permitted zone for ${orphan} or change the hostname in Administration first.`;
  }
  if (edgeDns && proposed.includes(edgeDns)) {
    return "The encrypted DNS hostname cannot be a permitted zone itself.";
  }
  return "";
}

function listenerStateBadge(state: ListenerCertState): { label: string; tone: string } {
  switch (state) {
    case "current":
      return { label: "Current root", tone: "green" };
    case "other_root":
      return { label: "Previous root", tone: "amber" };
    case "none":
      return { label: "No certificate", tone: "amber" };
    case "offline":
      return { label: "Offline", tone: "gray" };
  }
}

function groupListenersByEdge(listeners: readonly ListenerCertView[]) {
  const byEdge = new Map<string, { edgeId: string; edgeName: string; items: ListenerCertView[] }>();
  for (const l of listeners) {
    const existing = byEdge.get(l.edge_id);
    if (existing) existing.items.push(l);
    else byEdge.set(l.edge_id, { edgeId: l.edge_id, edgeName: l.edge_name, items: [l] });
  }
  return [...byEdge.values()];
}

interface ReviewSnapshot {
  from: string;
  baseVersion: string;
  proposed: string[];
  zonesChanged: boolean;
}

function downloadPemLocally(pem: string) {
  saveBlob(new Blob([pem], { type: "application/x-pem-file" }), "picket-lan-ca.pem");
}

function downloadDerLocally(der: Uint8Array) {
  saveBlob(new Blob([new Uint8Array(der)], { type: "application/x-x509-ca-cert" }), "picket-lan-ca.crt");
}

interface ZoneHostImpact {
  willChange: boolean;
  locksOutBrowser: boolean;
  currentHost: string | null;
  nextHost: string | null;
  nextUrl: string | null;
}

function computeZoneHostImpact(
  view: SettingsView,
  currentZones: readonly string[],
  proposedZones: readonly string[],
  openedLoc: Pick<Location, "protocol" | "hostname" | "port" | "origin">,
): ZoneHostImpact {
  if (view.stored.includes("web.names") || !proposedZones[0]) {
    return { willChange: false, locksOutBrowser: false, currentHost: null, nextHost: null, nextUrl: null };
  }
  const nextHost = `picket.${proposedZones[0]}`;
  const currentHost = currentZones[0] ? `picket.${currentZones[0]}` : null;
  if (nextHost === currentHost) {
    return { willChange: false, locksOutBrowser: false, currentHost, nextHost, nextUrl: null };
  }
  const browserHost = normalizeBrowserHost(openedLoc.hostname);
  const locksOutBrowser =
    Boolean(browserHost) && !isIpAddress(browserHost) && browserHost !== "localhost" && browserHost !== nextHost;
  const nextUrl = computeNextConsoleOrigin(
    view.settings.web?.tls ?? "managed",
    [nextHost],
    view.settings.web?.port ?? corePortDefaults.web,
    openedLoc,
  );
  return { willChange: true, locksOutBrowser, currentHost, nextHost, nextUrl };
}

function ZoneHostnameWarning({ impact, overwrite = false }: Readonly<{ impact: ZoneHostImpact; overwrite?: boolean }>) {
  if (!impact.willChange || !impact.nextHost) return null;
  let message: string;
  if (impact.locksOutBrowser) {
    message = overwrite
      ? `Changing the primary zone updates Core's default console hostname from ${impact.currentHost} to ${impact.nextHost} immediately, locking out this tab's current hostname.`
      : `Core derives its console hostname from the first zone (${impact.currentHost} → ${impact.nextHost}) and updates its Host allowlist immediately, so this tab's hostname will be locked out after rotation.`;
  } else {
    message = overwrite
      ? `Changing the primary zone updates Core's default console hostname to ${impact.nextHost} immediately.`
      : `Core derives its console hostname from the first zone and will switch it immediately to ${impact.nextHost}.`;
  }
  return (
    <Note severity={impact.locksOutBrowser ? "critical" : "warning"} title="Console hostname will change immediately">
      <p>{message}</p>
      {impact.nextUrl && (
        <div className="subscription">
          <small>Replacement console address</small>
          <CopyValue key={impact.nextUrl} label="Copy replacement console URL" value={impact.nextUrl} />
        </div>
      )}
    </Note>
  );
}

function LanCaDownloadActions({
  hasAvailablePem,
  validRoot,
  readyRoot,
  rootInvalid,
  pemHref,
  crtHref,
  httpFallback,
  needsDownload,
  onDownloadRequested,
}: Readonly<{
  hasAvailablePem: boolean;
  validRoot: RootCertificate | null;
  readyRoot: RootCertificate | null;
  rootInvalid: boolean;
  pemHref: string | null;
  crtHref: string | null;
  httpFallback: string | null;
  needsDownload: boolean;
  onDownloadRequested: () => void;
}>) {
  if (rootInvalid) return null;

  function renderPemAction() {
    if (validRoot) {
      return (
        <button
          type="button"
          className={"action " + (needsDownload ? "primary" : "secondary")}
          disabled={!readyRoot}
          onClick={() => {
            if (!readyRoot) return;
            downloadPemLocally(readyRoot.pem);
            onDownloadRequested();
          }}
        >
          <Download size={15} />
          Download PEM
        </button>
      );
    }
    if (hasAvailablePem || !pemHref) return null;
    return (
      <a className="action secondary" href={pemHref} download="picket-lan-ca.pem" onClick={onDownloadRequested}>
        Download PEM
      </a>
    );
  }

  function renderCrtAction() {
    if (validRoot) {
      return (
        <button
          type="button"
          className={"action " + (needsDownload ? "secondary" : "primary")}
          disabled={!readyRoot}
          onClick={() => {
            if (!readyRoot) return;
            downloadDerLocally(readyRoot.der);
            onDownloadRequested();
          }}
        >
          <Download size={15} />
          Download CRT
        </button>
      );
    }
    if (hasAvailablePem || !crtHref) return null;
    return (
      <a className="action primary" href={crtHref} download="picket-lan-ca.crt" onClick={onDownloadRequested}>
        <Download size={15} />
        Download CRT
      </a>
    );
  }

  return (
    <div className="row">
      {renderPemAction()}
      {renderCrtAction()}
      {httpFallback && httpFallback !== crtHref && (
        <a className="action secondary" href={httpFallback} download="picket-lan-ca.crt" onClick={onDownloadRequested}>
          Download CRT (HTTP)
        </a>
      )}
    </div>
  );
}

type RotationErrorOutcome =
  | { kind: "stale_root"; error: StaleRoot }
  | { kind: "stale_settings"; error: StaleSettings }
  | { kind: "rotated_after_drop"; fingerprint: string; pem: string | null }
  | { kind: "message"; message: string; clearReview: boolean };

function classifyRotationError(e: unknown, snapFrom: string): RotationErrorOutcome {
  if (e instanceof StaleRoot) return { kind: "stale_root", error: e };
  if (e instanceof StaleSettings) return { kind: "stale_settings", error: e };
  if (e instanceof RotationAnswerLost) {
    const nowFp = e.now?.lanca.fingerprint;
    if (nowFp && nowFp !== snapFrom) {
      return { kind: "rotated_after_drop", fingerprint: nowFp, pem: e.now.lanca.pem || null };
    }
    const message = nowFp
      ? "Connection dropped before Core's reply arrived, and the current root is unchanged. Review again before retrying."
      : "Connection dropped during rotation. Reload the page to confirm the active root fingerprint before retrying.";
    return { kind: "message", message, clearReview: true };
  }
  if (isCoreUnavailable(e)) {
    return {
      kind: "message",
      message: "Core's wall clock is not synchronised yet. Wait for time sync before rotating the LAN CA.",
      clearReview: false,
    };
  }
  return { kind: "message", message: mapWriteError(e).message, clearReview: false };
}

function stripTrailingSlashes(url: string): string {
  let end = url.length;
  while (end > 0 && url[end - 1] === "/") end -= 1;
  return url.slice(0, end);
}

function rotationButtonLabel(
  pending: boolean,
  reviewing: boolean,
  rootDrifted: boolean,
  zonesChanged: boolean,
): string {
  if (pending) return "Rotating…";
  if (reviewing && !rootDrifted) return "Replace root";
  return zonesChanged ? "Review zone rotation" : "Rotate root";
}

function LanCaRootSection({
  view,
  currentFp,
  clockSynced,
  needsDownload,
  rotatedFrom,
  hasAvailablePem,
  validRoot,
  readyRoot,
  rootError,
  subtleUnavailable,
  pemHref,
  crtHref,
  httpFallback,
  onDownloadRequested,
  onConfirmDownloaded,
}: Readonly<{
  view: SettingsView;
  currentFp: string;
  clockSynced: boolean;
  needsDownload: boolean;
  rotatedFrom: string | null;
  hasAvailablePem: boolean;
  validRoot: RootCertificate | null;
  readyRoot: RootCertificate | null;
  rootError: string | null;
  subtleUnavailable: boolean;
  pemHref: string | null;
  crtHref: string | null;
  httpFallback: string | null;
  onDownloadRequested: () => void;
  onConfirmDownloaded: () => void;
}>) {
  return (
    <section>
      <h2>
        <FingerprintPattern size={16} />
        Root certificate
      </h2>
      <p>Trust this root on devices that use Picket's HTTPS console, downloads, DoH or DoT services.</p>
      {!clockSynced && (
        <Note severity="warning" title="Core clock is not synchronised">
          <p>
            Core refuses LAN CA root rotation and new gateway certificate requests (HTTP 503) until host time is
            synchronised. This page checks automatically every few seconds.
          </p>
        </Note>
      )}
      {rootError && (
        <div role="alert">
          <Note severity="critical" title="Root certificate verification failed">
            <p>{rootError}</p>
          </Note>
        </div>
      )}
      {subtleUnavailable && !rootError && (
        <Note severity="warning" title="Browser fingerprint check unavailable">
          <p>
            This browser context cannot compute SHA-256 locally (for example over plain HTTP). Verify the downloaded
            file against <code>&lt;data-dir&gt;/lanca/ca.crt</code> on Core's host before installing it.
          </p>
        </Note>
      )}
      {needsDownload && (
        <Note
          severity="warning"
          title="Download the replacement root"
          action={
            <button type="button" className="text-link" onClick={onConfirmDownloaded}>
              I have the root file
            </button>
          }
        >
          <p>
            The LAN CA root was replaced{rotatedFrom ? ` (previous ${rotatedFrom.slice(0, 22)}…)` : ""}. Core has
            already switched its managed HTTPS certificate to the new root, so new HTTPS requests from this browser
            may fail until you trust it. Save the replacement root using <strong>Download PEM</strong> or{" "}
            <strong>Download CRT</strong> below, then confirm once you have saved the file before removing the old one.
          </p>
        </Note>
      )}
      <LanCaDownloadActions
        hasAvailablePem={hasAvailablePem}
        validRoot={validRoot}
        readyRoot={readyRoot}
        rootInvalid={Boolean(rootError)}
        pemHref={pemHref}
        crtHref={crtHref}
        httpFallback={httpFallback}
        needsDownload={needsDownload}
        onDownloadRequested={onDownloadRequested}
      />
      {currentFp && (
        <div className="subscription">
          <small>SHA-256 fingerprint</small>
          <CopyValue key={currentFp} value={currentFp} label="Copy fingerprint" />
        </div>
      )}
      {view.lanca.created_at && <small>Issued · {timestamp(view.lanca.created_at)}</small>}
      <SettingsGroup title="Device trust" icon={MonitorSmartphone}>
        <p>
          Before installing the root on any device, compare the downloaded file's SHA-256 fingerprint with the value
          above over a trusted connection to Core (or verify <code>&lt;data-dir&gt;/lanca/ca.crt</code> on Core's
          host). Add the root to each device's trusted certificates (and any separate browser trust store) and check
          connections before removing a previous root.
        </p>
      </SettingsGroup>
    </section>
  );
}

function LanCaGatewaySection({
  edgeDnsName,
  groupedListeners,
  go,
}: Readonly<{
  edgeDnsName: string;
  groupedListeners: ReturnType<typeof groupListenersByEdge>;
  go: Go;
}>) {
  return (
    <section>
      <h2>
        <Router size={16} />
        Gateway certificates
      </h2>
      <p>
        {edgeDnsName ? `DoH and DoT · ${escapeControl(edgeDnsName)}` : "Encrypted DNS is off in Administration."}
      </p>
      {edgeDnsName && groupedListeners.length === 0 && (
        <p>No gateways have reported encrypted DNS listener certificates yet.</p>
      )}
      {groupedListeners.map((group) => (
        <a key={group.edgeId} className="admin-line" {...go.link("unifi", group.edgeId)}>
          <span>{escapeControl(group.edgeName || group.edgeId)}</span>
          <span className="row">
            {group.items.map((item) => {
              const badge = listenerStateBadge(item.state);
              return (
                <State key={item.listener} tone={badge.tone}>
                  {item.listener.toUpperCase()}: {badge.label}
                </State>
              );
            })}
          </span>
        </a>
      ))}
    </section>
  );
}

function useCheckedRoot(availablePem: string, currentFp: string) {
  const parsedRoot = useMemo(() => (availablePem ? rootCertificate(availablePem) : null), [availablePem]);
  const validRoot = parsedRoot && "der" in parsedRoot ? parsedRoot : null;
  const [verifiedFp, setVerifiedFp] = useState<{ pem: string; fp: string | null } | null>(null);

  useEffect(() => {
    if (!validRoot) return;
    let active = true;
    void derFingerprint(validRoot.der).then((fp) => {
      if (active) setVerifiedFp({ pem: validRoot.pem, fp });
    });
    return () => {
      active = false;
    };
  }, [validRoot]);

  const rootChecked = validRoot !== null && verifiedFp?.pem === validRoot.pem;
  const derivedFp = rootChecked ? verifiedFp.fp : null;
  const subtleUnavailable = rootChecked && derivedFp === null;
  const rootParseError = parsedRoot && "why" in parsedRoot ? parsedRoot.why : null;
  const rootMismatch = Boolean(derivedFp && currentFp && derivedFp !== currentFp);
  let rootError: string | null = null;
  if (rootParseError) {
    rootError = `Could not parse the LAN CA certificate returned by Core (${rootParseError}).`;
  } else if (rootMismatch) {
    rootError =
      "The certificate bytes returned by Core do not match the reported SHA-256 fingerprint. Do not install it; verify <data-dir>/lanca/ca.crt directly on Core's host.";
  }
  return {
    validRoot,
    readyRoot: rootChecked && !rootMismatch ? validRoot : null,
    rootError,
    subtleUnavailable,
    displayFp: currentFp || derivedFp || "",
  };
}

function LanCaEditor({ view, go }: Readonly<{ view: SettingsView; go: Go }>) {
  const { identity, notify } = useLiveSession();
  const rotateLanca = useRotateLanca();
  const currentZones = view.lanca.zones;
  const currentFp = view.lanca.fingerprint || identity?.lanca_fingerprint || "";
  const clockSynced = view.lanca.clock_synced;

  const [zonesText, setZonesText] = useState<string | null>(null);
  const [editBaseVersion, setEditBaseVersion] = useState<string | null>(null);
  const [reviewSnapshot, setReviewSnapshot] = useState<ReviewSnapshot | null>(null);
  const [needsDownload, setNeedsDownload] = useState(false);
  const [rotatedFrom, setRotatedFrom] = useState<string | null>(null);
  const [rotatedRoot, setRotatedRoot] = useState<{ fingerprint: string; pem: string } | null>(null);
  const [error, setError] = useState("");
  const [staleRoot, setStaleRoot] = useState<StaleRoot | null>(null);
  const [staleSettings, setStaleSettings] = useState<StaleSettings | null>(null);
  const [openedLoc] = useState(() => ({
    protocol: window.location.protocol,
    hostname: window.location.hostname,
    port: window.location.port,
    origin: window.location.origin,
  }));

  const displayedZones = zonesText ?? currentZones.join(", ");
  const proposed = normalizeZonesInput(displayedZones);
  const zonesChanged = !sameZonesList(proposed, currentZones);
  const zoneIssue = validateZonesDraft(proposed, view);
  const reviewing = reviewSnapshot !== null;
  const rootDrifted = reviewSnapshot !== null && reviewSnapshot.from !== currentFp;
  const availablePem = view.lanca.pem || (rotatedRoot?.fingerprint === currentFp ? rotatedRoot.pem : "");
  const { validRoot, readyRoot, rootError, subtleUnavailable, displayFp } = useCheckedRoot(availablePem, currentFp);
  const hostImpact = computeZoneHostImpact(view, currentZones, reviewSnapshot?.proposed ?? proposed, openedLoc);

  const rootBase = stripTrailingSlashes(
    identity?.services.root ?? identity?.services.downloads ?? identity?.services.downloads_http ?? "",
  );
  const crtHref = rootBase ? `${rootBase}/lanca/ca.crt` : null;
  const pemHref = rootBase ? `${rootBase}/lanca/ca.pem` : null;
  const httpFallback = identity?.services.downloads_http
    ? `${stripTrailingSlashes(identity.services.downloads_http)}/lanca/ca.crt`
    : null;

  const edgeDnsName = view.settings.edge_dns?.name?.trim() ?? "";
  const groupedListeners = groupListenersByEdge(view.lanca.listeners);

  function resetDraft() {
    setZonesText(null);
    setEditBaseVersion(null);
    setReviewSnapshot(null);
    setError("");
    setStaleRoot(null);
    setStaleSettings(null);
  }

  function applyRotationOutcome(outcome: RotationErrorOutcome, from: string) {
    switch (outcome.kind) {
      case "stale_root":
        setStaleRoot(outcome.error);
        setReviewSnapshot(null);
        return;
      case "stale_settings":
        setStaleSettings(outcome.error);
        return;
      case "rotated_after_drop":
        setRotatedFrom(from);
        if (outcome.pem) setRotatedRoot({ fingerprint: outcome.fingerprint, pem: outcome.pem });
        setNeedsDownload(true);
        resetDraft();
        notify("LAN CA root rotated after connection drop — download the new root");
        return;
      case "message":
        if (outcome.clearReview) setReviewSnapshot(null);
        setError(outcome.message);
    }
  }

  async function runRotation(overwriteSettings: boolean) {
    const snap = reviewSnapshot;
    if (snap?.from !== currentFp) {
      setReviewSnapshot(null);
      setError("The LAN CA root changed while confirmation was open. Review the current fingerprint and confirm again.");
      return;
    }
    setError("");
    setStaleRoot(null);
    setStaleSettings(null);
    try {
      const result = await rotateLanca.mutateAsync({
        from: snap.from,
        zones: snap.zonesChanged ? snap.proposed : undefined,
        baseVersion: overwriteSettings ? undefined : snap.baseVersion,
      });
      const changed = result.lanca.fingerprint !== snap.from;
      setRotatedFrom(changed ? snap.from : null);
      if (changed && result.lanca.pem) {
        setRotatedRoot({ fingerprint: result.lanca.fingerprint, pem: result.lanca.pem });
      }
      setNeedsDownload(changed);
      setZonesText(null);
      setEditBaseVersion(null);
      setReviewSnapshot(null);
      notify(changed ? "LAN CA root rotated — download the new root certificate" : "LAN CA root unchanged");
    } catch (e) {
      applyRotationOutcome(classifyRotationError(e, snap.from), snap.from);
    }
  }

  return (
    <div className="browser-integration admin-page">
      <LanCaRootSection
        view={view}
        currentFp={displayFp}
        clockSynced={clockSynced}
        needsDownload={needsDownload}
        rotatedFrom={rotatedFrom}
        hasAvailablePem={Boolean(availablePem)}
        validRoot={validRoot}
        readyRoot={readyRoot}
        rootError={rootError}
        subtleUnavailable={subtleUnavailable}
        pemHref={pemHref}
        crtHref={crtHref}
        httpFallback={httpFallback}
        onDownloadRequested={() =>
          notify(
            needsDownload
              ? "Replacement root download requested — confirm once saved"
              : "Root certificate download requested",
          )
        }
        onConfirmDownloaded={() => {
          setNeedsDownload(false);
          notify("Replacement root confirmed");
        }}
      />

      <LanCaGatewaySection edgeDnsName={edgeDnsName} groupedListeners={groupedListeners} go={go} />

      <section>
        <h2>
          <Globe size={16} />
          Permitted zones and rotation
        </h2>
        <p>
          Changing permitted zones or rotating the root replaces the LAN CA certificate and reissues console and
          gateway certificates.
        </p>
        <label className="field">
          <span>Permitted zones</span>
          <input
            data-unsaved={zonesChanged || undefined}
            aria-label="Permitted zones"
            spellCheck={false}
            value={displayedZones}
            onChange={(e) => {
              setZonesText(e.target.value);
              if (editBaseVersion === null) setEditBaseVersion(view.version);
              setReviewSnapshot(null);
              setError("");
              setStaleRoot(null);
              setStaleSettings(null);
            }}
          />
        </label>
        {zoneIssue && (
          <div role="alert">
            <Note severity="warning" title="Check permitted zones">
              <p>{zoneIssue}</p>
            </Note>
          </div>
        )}
        {error && (
          <div role="alert">
            <Note severity="critical" title="Rotation failed">
              <p>{error}</p>
            </Note>
          </div>
        )}
        {staleRoot && (
          <div role="alert">
            <Note severity="warning" title="LAN CA root changed elsewhere">
              <p>{staleRoot.message}</p>
              <div className="live-conflict-actions">
                <button type="button" className="action secondary" onClick={resetDraft}>
                  Reload root state
                </button>
              </div>
            </Note>
          </div>
        )}
        {staleSettings && (
          <SettingsConflictBanner
            conflict={staleSettings}
            saving={rotateLanca.isPending}
            warnings={
              <>
                <Note severity="warning" title="Root rotation impact">
                  <p>
                    Rotating replaces the LAN CA root certificate. Every device must trust the replacement root to
                    reconnect.
                  </p>
                </Note>
                <ZoneHostnameWarning impact={hostImpact} overwrite />
              </>
            }
            onReload={resetDraft}
            onOverwrite={() => void runRotation(true)}
          />
        )}
        {rootDrifted && (
          <div role="alert">
            <Note severity="warning" title="LAN CA root changed while confirming">
              <p>
                Another change replaced the LAN CA root while this confirmation was open. Review the current
                fingerprint above before rotating again.
              </p>
            </Note>
          </div>
        )}
        {reviewing && !rootDrifted && !staleSettings && (
          <>
            <Note severity="warning" title="Confirm root certificate replacement">
              <p>
                Core will generate a new LAN CA root for {reviewSnapshot.proposed.join(", ")} (replacing{" "}
                <code>{reviewSnapshot.from.slice(0, 22)}…</code>) and reissue console and gateway certificates. Devices
                will need the new root to trust HTTPS, DoH and DoT. Offline gateways renew when they reconnect.
              </p>
            </Note>
            <ZoneHostnameWarning impact={hostImpact} />
          </>
        )}
        <div className="row">
          {(reviewing || zonesChanged) && (
            <button type="button" className="action secondary" disabled={rotateLanca.isPending} onClick={resetDraft}>
              Cancel
            </button>
          )}
          <button
            type="button"
            className={"action " + (reviewing && !rootDrifted ? "primary" : "secondary")}
            disabled={Boolean(zoneIssue) || !clockSynced || rotateLanca.isPending}
            onClick={() => {
              if (!reviewing || rootDrifted) {
                setError("");
                setStaleRoot(null);
                setStaleSettings(null);
                setReviewSnapshot({
                  from: currentFp,
                  baseVersion: editBaseVersion ?? view.version,
                  proposed,
                  zonesChanged,
                });
                return;
              }
              void runRotation(false);
            }}
          >
            {rotationButtonLabel(rotateLanca.isPending, reviewing, rootDrifted, zonesChanged)}
          </button>
        </div>
      </section>
    </div>
  );
}

export function LiveLanCaPage({ go }: Readonly<{ go: Go }>) {
  const settingsQuery = useSettings({
    refetchInterval: (view) => (view?.lanca.clock_synced === false ? 5_000 : false),
  });
  if (settingsQuery.isPending) {
    return (
      <div className="live-scroll admin-scroll" data-settings-loading="true">
        <p className="log-empty">Loading LAN CA state from Core…</p>
      </div>
    );
  }
  if (settingsQuery.isError && !settingsQuery.data) {
    return (
      <div className="live-scroll admin-scroll">
        <Note severity="critical" title="Could not load LAN CA state">
          <p>{errorMessage(settingsQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void settingsQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      </div>
    );
  }
  return (
    <div className="live-scroll admin-scroll">
      <LanCaEditor view={settingsQuery.data} go={go} />
    </div>
  );
}

function phaseTone(phase: RecoveryOperation["phase"]): string {
  if (phase === "completed") return "green";
  if (phase === "failed" || phase === "rejected") return "red";
  return "amber";
}

function describeBackupError(error: unknown): string {
  if (error instanceof DOMException && error.name === "AbortError") return "Backup download cancelled.";
  if (error instanceof ApiError) {
    if (error.status === 409) return "Another instance backup is already in progress. Wait for it to finish and try again.";
    if (error.status === 507) return "Core does not have enough free disk space on the data volume to snapshot the database.";
    return error.message;
  }
  return errorMessage(error);
}

export function LiveBackupPage() {
  const { notify } = useLiveSession();
  const recoveryQuery = useInstanceRecovery({
    refetchInterval: (data) => (data?.current ? 5_000 : false),
  });
  const [container, setContainer] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [progress, setProgress] = useState<{ received: number; total: number | null } | null>(null);
  const [downloadStatus, setDownloadStatus] = useState("");
  const [downloadError, setDownloadError] = useState("");
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => () => abortRef.current?.abort(), []);

  const command = offlineRecoveryCommand(container);

  async function startBackupDownload() {
    setDownloadError("");
    setDownloadStatus("");
    setProgress({ received: 0, total: null });
    setDownloading(true);
    const controller = new AbortController();
    abortRef.current = controller;
    try {
      await download("/instance/backup", undefined, "picket-backup.tar.zst", {
        signal: controller.signal,
        onProgress: (received, total) => setProgress({ received, total }),
      });
      setDownloadStatus("Backup archive ready; check your browser downloads to confirm it saved.");
      notify("Backup download requested");
    } catch (e) {
      const cancelled =
        controller.signal.aborted ||
        (e instanceof DOMException && e.name === "AbortError") ||
        (e instanceof ApiError && e.code === "aborted");
      if (cancelled) {
        setDownloadStatus("Backup download cancelled.");
      } else {
        setDownloadError(describeBackupError(e));
      }
    } finally {
      abortRef.current = null;
      setDownloading(false);
      setProgress(null);
      void recoveryQuery.refetch();
    }
  }

  const recovery = recoveryQuery.data;
  const recent = recovery?.recent ?? [];

  return (
    <div className="live-scroll admin-scroll">
      <div className="browser-integration admin-page">
        <section>
          <h2>
            <ArchiveArrowUp size={16} />
            Instance backup
          </h2>
          <p>
            Downloads a compressed <code>.tar.zst</code> snapshot of Core's database, instance identity, LAN CA,
            configuration and encrypted secrets. Keep the archive as private as Core's data directory.
          </p>
          <div className="row">
            <button
              type="button"
              className="action primary"
              disabled={downloading}
              onClick={() => void startBackupDownload()}
            >
              <Download size={15} />
              {downloading ? "Downloading backup…" : "Download backup"}
            </button>
            {downloading && (
              <button
                type="button"
                className="action secondary"
                onClick={() => abortRef.current?.abort()}
              >
                Cancel
              </button>
            )}
          </div>
          {progress && (
            <output>
              Received {formatBytes(progress.received)}
              {progress.total != null ? ` of ${formatBytes(progress.total)}` : ""}…
            </output>
          )}
          {downloadStatus && !downloading && <output>{downloadStatus}</output>}
          {downloadError && (
            <div role="alert">
              <Note severity="critical" title="Backup download failed">
                <p>{downloadError}</p>
              </Note>
            </div>
          )}
        </section>

        <section>
          <h2>
            <History size={16} />
            Recovery history
          </h2>
          {recoveryQuery.isPending && !recovery && <p>Loading recovery history…</p>}
          {recoveryQuery.isError && !recovery && (
            <Note
              severity="warning"
              title="Could not load recovery history"
              action={
                <button type="button" className="text-link" onClick={() => void recoveryQuery.refetch()}>
                  Retry
                </button>
              }
            >
              <p>{errorMessage(recoveryQuery.error)}</p>
            </Note>
          )}
          {recovery && (
            <>
              <FactList
                rows={[
                  { label: "Active dataset", value: recovery.dataset ? escapeControl(recovery.dataset) : "—" },
                  {
                    label: "Active recovery",
                    value: recovery.current ? escapeControl(recovery.current.phase) : "None",
                  },
                ]}
              />
              {recent.length === 0 ? (
                <p>No offline recoveries have run on this data directory yet.</p>
              ) : (
                <div className="recovery-history-list">
                  {recent.map((op) => (
                    <div key={op.id} className="admin-line">
                      <div>
                        <strong>{escapeControl(op.source)}</strong> · {timestamp(op.finished_at ?? op.updated_at)}
                        {op.error && <p>{escapeControl(op.error)}</p>}
                        {op.previous_kept_until && (
                          <small>Previous state kept until {timestamp(op.previous_kept_until)}</small>
                        )}
                      </div>
                      <State tone={phaseTone(op.phase)}>{escapeControl(op.phase)}</State>
                    </div>
                  ))}
                </div>
              )}
            </>
          )}
        </section>

        <section>
          <h2>
            <Terminal size={16} />
            Offline recovery
          </h2>
          <p>
            Restore using a Core release with the same database schema version. On a fresh host, run{" "}
            <code>picket-core init</code> first. If a listener binding blocks startup after restoring, run{" "}
            <code>picket-core reset-listeners --data-dir &lt;data-dir&gt;</code>.
          </p>
          <fieldset className="segments" aria-label="Installation">
            {(["Systemd", "Docker"] as const).map((name, i) => (
              <button key={name} type="button" aria-pressed={container === (i === 1)} onClick={() => setContainer(i === 1)}>
                {name}
              </button>
            ))}
          </fieldset>
          <p>
            Replace the example paths{container ? " and image version" : ""}. The service user must be able to read
            the archive.
          </p>
          <CopyValue key={container ? "docker" : "systemd"} label="Copy recovery commands" value={command} />
          <p>
            Core starts only if <code>recover</code> accepts the archive. If the archive is refused, leave Core
            stopped, check the error output, and fix the archive or release mismatch before retrying — or start the
            existing instance explicitly if you decide not to restore.
          </p>
          <p>
            Check service logs after startup. Recovery replaces the instance identity and LAN CA, preserves the current
            admin password and starts with empty query logs and charts.
          </p>
        </section>
      </div>
    </div>
  );
}
