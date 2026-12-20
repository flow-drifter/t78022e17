import { useEffect, useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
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
import { lancaEventOf, useUiEvent } from "@/api/events";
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
import { qk } from "@/api/queries/keys";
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

function normalizeDnsHost(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.$/, "");
}

function normalizeZonesArray(zones: readonly string[]): string[] {
  const out: string[] = [];
  for (const part of zones) {
    const z = normalizeDnsHost(part);
    if (z && !out.includes(z)) out.push(z);
  }
  return out;
}

function normalizeZonesInput(raw: string): string[] {
  return normalizeZonesArray(raw.split(/[\s,]+/));
}

function sameZonesList(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const sa = [...a].toSorted((x, y) => x.localeCompare(y));
  const sb = [...b].toSorted((x, y) => x.localeCompare(y));
  return sa.every((v, i) => v === sb[i]);
}

function sameOrderedZones(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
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
  const webNames = (view.settings.web?.names ?? []).map(normalizeDnsHost).filter(Boolean);
  const edgeDnsStored = stored.has("edge_dns.name");
  const edgeDns = edgeDnsStored ? normalizeDnsHost(view.settings.edge_dns?.name ?? "") : "";
  const inUse = [...webNames, ...(edgeDns ? [edgeDns] : [])];
  const orphan = inUse.find((n) => !proposed.some((z) => isUnderZone(n, z)));
  if (orphan) {
    return `Keep a permitted zone for ${orphan} or change the hostname in Administration first.`;
  }
  if (edgeDns && proposed.includes(edgeDns)) {
    return "The encrypted DNS hostname cannot be a permitted zone itself.";
  }
  if (!edgeDnsStored && proposed[0]) {
    const inheritedEdgeDns = `dns.${proposed[0]}`;
    const effectiveWeb = webNames.length > 0 ? webNames : [`picket.${proposed[0]}`];
    const collides = effectiveWeb.find((w) => w === inheritedEdgeDns || w.slice(w.indexOf(".") + 1) === inheritedEdgeDns);
    if (collides) {
      return `Inherited encrypted DNS hostname ${inheritedEdgeDns} would collide with console hostname ${collides}. Set an explicit encrypted DNS hostname in Administration first.`;
    }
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
  zonesSetChanged: boolean;
  zonesEdited: boolean;
  previousZones: string[];
}

interface ExternalRotationState {
  previous: string;
  current: string;
  supersededOwn: string | null;
}

function downloadPemLocally(pem: string) {
  saveBlob(new Blob([pem], { type: "application/x-pem-file" }), "picket-lan-ca.pem");
}

function downloadDerLocally(der: Uint8Array) {
  saveBlob(new Blob([new Uint8Array(der)], { type: "application/x-x509-ca-cert" }), "picket-lan-ca.crt");
}

interface ZoneHostImpact {
  willChange: boolean;
  webWillChange: boolean;
  locksOutBrowser: boolean;
  currentHost: string | null;
  nextHost: string | null;
  nextUrl: string | null;
  edgeDnsWillChange: boolean;
  currentEdgeDns: string | null;
  nextEdgeDns: string | null;
}

function computeZoneHostImpact(
  view: SettingsView,
  currentZones: readonly string[],
  proposedZones: readonly string[],
  openedLoc: Pick<Location, "protocol" | "hostname" | "port" | "origin">,
): ZoneHostImpact {
  const empty: ZoneHostImpact = {
    willChange: false,
    webWillChange: false,
    locksOutBrowser: false,
    currentHost: null,
    nextHost: null,
    nextUrl: null,
    edgeDnsWillChange: false,
    currentEdgeDns: null,
    nextEdgeDns: null,
  };
  const nextPrimary = proposedZones[0];
  const currentPrimary = currentZones[0] ?? null;
  if (!nextPrimary || nextPrimary === currentPrimary) return empty;

  const explicitWebNames = (view.settings.web?.names ?? []).map(normalizeDnsHost).filter(Boolean);
  const webWillChange = explicitWebNames.length === 0;
  const currentHost = webWillChange && currentPrimary ? `picket.${currentPrimary}` : null;
  const nextHost = webWillChange ? `picket.${nextPrimary}` : null;
  const browserHost = normalizeBrowserHost(openedLoc.hostname);
  const locksOutBrowser =
    webWillChange &&
    Boolean(browserHost) &&
    !isIpAddress(browserHost) &&
    browserHost !== "localhost" &&
    browserHost !== nextHost;
  const nextUrl =
    webWillChange && nextHost
      ? computeNextConsoleOrigin(
          view.settings.web?.tls ?? "managed",
          [nextHost],
          view.settings.web?.port ?? corePortDefaults.web,
          openedLoc,
        )
      : null;

  const edgeDnsInherited = !view.stored.includes("edge_dns.name");
  const edgeDnsWillChange = edgeDnsInherited;
  const currentEdgeDns = edgeDnsWillChange && currentPrimary ? `dns.${currentPrimary}` : null;
  const nextEdgeDns = edgeDnsWillChange ? `dns.${nextPrimary}` : null;

  return {
    willChange: webWillChange || edgeDnsWillChange,
    webWillChange,
    locksOutBrowser,
    currentHost,
    nextHost,
    nextUrl,
    edgeDnsWillChange,
    currentEdgeDns,
    nextEdgeDns,
  };
}

type WebTlsMode = "managed" | "file" | "off";

type LostAnswerPending = {
  from: string;
  snap: ReviewSnapshot;
  updateCount: number;
};

function resolveRunningWebTls(
  runningTls: string | undefined,
  savedTls: string | undefined,
  plainHttp: boolean | undefined,
): WebTlsMode {
  if (runningTls === "managed" || runningTls === "file" || runningTls === "off") return runningTls;
  if (plainHttp === true) return "off";
  if (savedTls === "off") return plainHttp === false ? "managed" : "off";
  return "managed";
}

function pendingTlsRestartNote(webTls: WebTlsMode, savedTls: string | undefined): string {
  if (!savedTls || savedTls === webTls) return "";
  if (webTls === "managed") {
    const label = savedTls === "file" ? "an external certificate file" : "plain HTTP";
    return ` (${label} was saved but does not take effect until Core restarts)`;
  }
  if (webTls === "file") {
    const label = savedTls === "off" ? "plain HTTP" : "managed HTTPS";
    return ` (a saved ${label} change takes effect after restart)`;
  }
  return " (a saved HTTPS change takes effect after restart)";
}

function listenerRotationCopy(webTls: WebTlsMode, savedTls: string | undefined) {
  const pending = pendingTlsRestartNote(webTls, savedTls);
  if (webTls === "file") {
    return {
      intro: `Core's console currently uses an externally supplied TLS certificate${pending}; trust this LAN CA root on devices that use Picket's gateway DoH, DoT or browser extension HTTPS endpoints.`,
      reviewDetail: `Core's console and downloads ports continue using your configured external certificate file${pending} and will not be reissued by this rotation. Gateways will reissue their managed DoH and DoT certificates from the new root, so devices using encrypted DNS, the browser extension against gateway HTTPS APIs, and any trust store holding the old root will need the new root.`,
      postRotationDetail: `Core's console and downloads ports continue using your externally supplied certificate file${pending}. Gateways are switching DoH and DoT to the new root — save the replacement root below, verify its fingerprint, and confirm once you have saved the file before updating devices and trust stores.`,
    };
  }
  if (webTls === "off") {
    return {
      intro: `Core's console currently uses plain HTTP${pending}; trust this LAN CA root on devices that use Picket's gateway DoH, DoT or browser extension HTTPS endpoints.`,
      reviewDetail: `Core's console and downloads ports currently use plain HTTP${pending} and do not use a LAN CA certificate. Gateways will reissue their managed DoH and DoT certificates from the new root, so devices using encrypted DNS, the browser extension against gateway HTTPS APIs, and any trust store holding the old root will need the new root.`,
      postRotationDetail: `Core's console currently runs over plain HTTP${pending}, so browser access to the console does not depend on this root. Gateways are switching DoH and DoT to the new root — save the replacement root below, verify it against <data-dir>/lanca/ca.crt on Core's host, and confirm once you have saved the file.`,
    };
  }
  return {
    intro: `Trust this root on devices that use Picket's managed HTTPS console, downloads, DoH or DoT services${pending}.`,
    reviewDetail: `Core will immediately reissue its managed HTTPS certificate for the console and downloads ports${pending}, and gateways will renew their DoH and DoT certificates. New HTTPS requests from this browser may fail until you trust the replacement root, and devices trusting the LAN CA will need the new root.`,
    postRotationDetail: `Core has already switched its managed HTTPS certificate to the new root${pending}, so new HTTPS requests from this browser may fail until you trust it. Save the replacement root using Download PEM or Download CRT below, verify its fingerprint, and confirm once you have saved the file before leaving or removing the old root.`,
  };
}

function ZoneHostnameWarning({
  impact,
  webTls,
  overwrite = false,
}: Readonly<{ impact: ZoneHostImpact; webTls?: string; overwrite?: boolean }>) {
  if (!impact.willChange) return null;
  let webMessage = "";
  if (impact.webWillChange && impact.nextHost) {
    if (impact.locksOutBrowser) {
      webMessage = overwrite
        ? `Changing the primary zone updates Core's default console hostname from ${impact.currentHost} to ${impact.nextHost} immediately, locking out this tab's current hostname.`
        : `Core derives its console hostname from the first zone (${impact.currentHost} → ${impact.nextHost}) and updates its Host allowlist immediately, so this tab's hostname will be locked out after rotation.`;
    } else {
      webMessage = overwrite
        ? `Changing the primary zone updates Core's default console hostname to ${impact.nextHost} immediately.`
        : `Core derives its console hostname from the first zone and will switch it immediately to ${impact.nextHost}.`;
    }
  }
  return (
    <>
      {impact.webWillChange && impact.nextHost && (
        <Note severity={impact.locksOutBrowser ? "critical" : "warning"} title="Console hostname will change immediately">
          <p>{webMessage}</p>
          {webTls === "file" && (
            <p>
              Core uses an external TLS certificate file: make sure that certificate covers{" "}
              <code>{impact.nextHost}</code> before reconnecting by hostname.
            </p>
          )}
          {impact.nextUrl && (
            <div className="subscription">
              <small>Replacement console address</small>
              <CopyValue key={impact.nextUrl} label="Copy replacement console URL" value={impact.nextUrl} />
            </div>
          )}
        </Note>
      )}
      {impact.edgeDnsWillChange && impact.nextEdgeDns && (
        <Note severity="warning" title="Encrypted DNS hostname will change immediately">
          <p>
            Encrypted DNS inherits the first zone and will switch immediately from{" "}
            <code>{impact.currentEdgeDns}</code> to <code>{impact.nextEdgeDns}</code>. Devices configured for the old
            hostname will lose DoH and DoT until updated.
          </p>
        </Note>
      )}
    </>
  );
}

function PostRotationAddressNotice({
  impact,
  onDismiss,
}: Readonly<{ impact: ZoneHostImpact; onDismiss: () => void }>) {
  if (!impact.willChange) return null;
  return (
    <Note
      severity={impact.locksOutBrowser ? "critical" : "warning"}
      title="Updated addresses after rotation"
      action={
        <button type="button" className="text-link" onClick={onDismiss}>
          Dismiss
        </button>
      }
    >
      {impact.webWillChange && impact.nextHost && (
        <>
          <p>
            Core's console hostname switched immediately from <code>{impact.currentHost}</code> to{" "}
            <code>{impact.nextHost}</code>.
            {impact.locksOutBrowser ? " Reconnect at the replacement console address below." : ""}
          </p>
          {impact.nextUrl && (
            <div className="subscription">
              <small>Replacement console address</small>
              <CopyValue key={impact.nextUrl} label="Copy replacement console URL" value={impact.nextUrl} />
            </div>
          )}
        </>
      )}
      {impact.edgeDnsWillChange && impact.nextEdgeDns && (
        <>
          <p>
            Inherited encrypted DNS hostname switched from <code>{impact.currentEdgeDns}</code> to{" "}
            <code>{impact.nextEdgeDns}</code>. Update devices using DoH or DoT to the new hostname.
          </p>
          <div className="subscription">
            <small>Replacement encrypted DNS hostname</small>
            <CopyValue key={impact.nextEdgeDns} label="Copy encrypted DNS hostname" value={impact.nextEdgeDns} />
          </div>
        </>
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
  | { kind: "rotated_after_drop"; fingerprint: string; pem: string | null; view: SettingsView }
  | { kind: "lost_unconfirmed"; message: string }
  | { kind: "message"; message: string; clearReview: boolean };

function classifyRotationError(e: unknown, snapFrom: string, webTls: string | undefined): RotationErrorOutcome {
  if (e instanceof StaleRoot) return { kind: "stale_root", error: e };
  if (e instanceof StaleSettings) return { kind: "stale_settings", error: e };
  if (e instanceof RotationAnswerLost) {
    const now = e.now;
    const nowFp = now?.lanca.fingerprint;
    if (now && nowFp && nowFp !== snapFrom) {
      return { kind: "rotated_after_drop", fingerprint: nowFp, pem: now.lanca.pem || null, view: now };
    }
    if (nowFp) {
      return {
        kind: "message",
        message:
          "Connection dropped before Core's reply arrived, and the current root is unchanged. Review again before retrying.",
        clearReview: true,
      };
    }
    const tlsHint =
      webTls === "managed"
        ? " Under managed HTTPS, Core may already have switched to the new root, so check <data-dir>/lanca/ca.crt on Core's host if this browser cannot reconnect."
        : "";
    return {
      kind: "lost_unconfirmed",
      message: `Connection dropped during rotation and current LAN CA details could not be refreshed.${tlsHint} Retry refresh to confirm the active root fingerprint before retrying.`,
    };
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

function reviewConfirmationLead(snap: ReviewSnapshot): string {
  const joined = snap.proposed.join(", ");
  if (snap.zonesSetChanged) return `Core will generate a new LAN CA root for ${joined} (replacing `;
  if (snap.zonesEdited) {
    return `The permitted zone set is unchanged, and Core will save zone order ${joined} while generating a new LAN CA root (replacing `;
  }
  return `Core will generate a new LAN CA root for ${joined} (replacing `;
}

function rotationButtonLabel(
  pending: boolean,
  reviewing: boolean,
  rootDrifted: boolean,
  zonesSetChanged: boolean,
  zonesEdited: boolean,
): string {
  if (pending) return "Rotating…";
  if (reviewing && !rootDrifted) return "Replace root";
  if (zonesSetChanged) return "Review zone rotation";
  if (zonesEdited) return "Review zone order rotation";
  return "Rotate root";
}

function computeStaleCacheMessage(params: {
  lostAnswerPending: boolean;
  staleRootMissingCurrent: boolean;
  staleSettingsMissingCurrent: boolean;
  externalRotationPending: boolean;
  refreshError: unknown;
}): string | null {
  if (params.lostAnswerPending) {
    return "Connection dropped during rotation and current LAN CA details could not be refreshed. Cached certificate details below are not confirmed.";
  }
  if (params.staleRootMissingCurrent) {
    return "The LAN CA root changed on Core, and current CA details could not be refreshed. Cached certificate details below are out of date.";
  }
  if (params.staleSettingsMissingCurrent) {
    return "Settings changed elsewhere, and current LAN CA details could not be refreshed. Cached certificate details below may be out of date.";
  }
  if (params.externalRotationPending) {
    return "Another session replaced the LAN CA root. Refreshing current certificate details from Core before enabling downloads.";
  }
  if (params.refreshError != null) {
    return `Could not refresh LAN CA state from Core (${errorMessage(params.refreshError)}). Showing the last cached certificate details.`;
  }
  return null;
}

function isRotationActionDisabled(params: {
  zoneIssue: string;
  clockSynced: boolean;
  pending: boolean;
  staleRootMissingCurrent: boolean;
  staleSettingsMissingCurrent: boolean;
  lostAnswerPending: boolean;
  externalRotationPending: boolean;
}): boolean {
  return (
    Boolean(params.zoneIssue) ||
    !params.clockSynced ||
    params.pending ||
    params.staleRootMissingCurrent ||
    params.staleSettingsMissingCurrent ||
    params.lostAnswerPending ||
    params.externalRotationPending
  );
}

const NOOP_PENDING_ROOT = (_pending: boolean) => {
  /* default no-op when mounted outside the live shell */
};

function LanCaRootSection({
  view,
  webTls,
  currentFp,
  clockSynced,
  needsDownload,
  rotatedFrom,
  externalRotation,
  externalRotationPending,
  postRotationImpact,
  staleCacheMessage,
  refreshing,
  hideDownloads,
  hasAvailablePem,
  validRoot,
  readyRoot,
  rootError,
  subtleUnavailable,
  pemHref,
  crtHref,
  httpFallback,
  onRetryRefresh,
  onDismissExternalRotation,
  onDismissPostRotationImpact,
  onDownloadRequested,
  onConfirmDownloaded,
}: Readonly<{
  view: SettingsView;
  webTls: WebTlsMode;
  currentFp: string;
  clockSynced: boolean;
  needsDownload: boolean;
  rotatedFrom: string | null;
  externalRotation: ExternalRotationState | null;
  externalRotationPending: boolean;
  postRotationImpact: ZoneHostImpact | null;
  staleCacheMessage: string | null;
  refreshing: boolean;
  hideDownloads: boolean;
  hasAvailablePem: boolean;
  validRoot: RootCertificate | null;
  readyRoot: RootCertificate | null;
  rootError: string | null;
  subtleUnavailable: boolean;
  pemHref: string | null;
  crtHref: string | null;
  httpFallback: string | null;
  onRetryRefresh: () => void;
  onDismissExternalRotation: () => void;
  onDismissPostRotationImpact: () => void;
  onDownloadRequested: () => void;
  onConfirmDownloaded: () => void;
}>) {
  const copy = listenerRotationCopy(webTls, view.settings.web?.tls);
  return (
    <section>
      <h2>
        <FingerprintPattern size={16} />
        Root certificate
      </h2>
      <p>{copy.intro}</p>
      {staleCacheMessage && (
        <div role="alert">
          <Note
            severity="warning"
            title="LAN CA details may be out of date"
            action={
              <button type="button" className="text-link" disabled={refreshing} onClick={onRetryRefresh}>
                {refreshing ? "Retrying…" : "Retry refresh"}
              </button>
            }
          >
            <p>{staleCacheMessage}</p>
          </Note>
        </div>
      )}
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
      {externalRotation && (
        <div role="alert">
          <Note
            severity="warning"
            title="LAN CA root replaced in another session"
            action={
              !needsDownload && !externalRotationPending ? (
                <button type="button" className="text-link" onClick={onDismissExternalRotation}>
                  Dismiss
                </button>
              ) : undefined
            }
          >
            <p>
              Another tab or administrator replaced the LAN CA root (previous{" "}
              <code>{externalRotation.previous.slice(0, 22)}…</code> → active{" "}
              <code>
                {externalRotationPending ? externalRotation.current : `${externalRotation.current.slice(0, 22)}…`}
              </code>
              ).
              {externalRotation.supersededOwn
                ? ` The root you previously rotated to (${externalRotation.supersededOwn.slice(0, 22)}…) has already been superseded — save and confirm the active root instead.`
                : ""}
              {externalRotationPending
                ? " Waiting for Core's updated certificate bytes before enabling downloads."
                : " Confirm you are saving the active fingerprint below."}
            </p>
          </Note>
        </div>
      )}
      {needsDownload && !hideDownloads && (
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
            The LAN CA root was replaced{rotatedFrom ? ` (previous ${rotatedFrom.slice(0, 22)}…)` : ""}
            {currentFp ? ` — active ${currentFp.slice(0, 22)}…` : ""}. {copy.postRotationDetail}
          </p>
        </Note>
      )}
      {postRotationImpact && (
        <PostRotationAddressNotice impact={postRotationImpact} onDismiss={onDismissPostRotationImpact} />
      )}
      <LanCaDownloadActions
        hasAvailablePem={hasAvailablePem}
        validRoot={validRoot}
        readyRoot={readyRoot}
        rootInvalid={Boolean(rootError) || hideDownloads}
        pemHref={pemHref}
        crtHref={crtHref}
        httpFallback={httpFallback}
        needsDownload={needsDownload}
        onDownloadRequested={onDownloadRequested}
      />
      {currentFp && (
        <div className="subscription">
          <small>{staleCacheMessage ? "Cached SHA-256 fingerprint (unconfirmed)" : "SHA-256 fingerprint"}</small>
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

function useLostRotationRecovery(
  pending: LostAnswerPending | null,
  onResolved: (pending: LostAnswerPending, fresh: SettingsView) => void,
) {
  const qc = useQueryClient();
  const onResolvedRef = useRef(onResolved);
  useEffect(() => {
    onResolvedRef.current = onResolved;
  }, [onResolved]);

  useEffect(() => {
    if (!pending) return;
    let handled = false;
    const tryResolve = (state: ReturnType<typeof qc.getQueryState<SettingsView>>) => {
      if (handled || state?.status !== "success" || state.dataUpdateCount <= pending.updateCount || !state.data) {
        return;
      }
      handled = true;
      onResolvedRef.current(pending, state.data);
    };
    const unsub = qc.getQueryCache().subscribe((event) => {
      if (event.type !== "updated") return;
      if (event.query !== qc.getQueryCache().find({ queryKey: qk.settings })) return;
      tryResolve(qc.getQueryState<SettingsView>(qk.settings));
    });
    const current = qc.getQueryState<SettingsView>(qk.settings);
    if (current?.status === "success" && current.dataUpdateCount > pending.updateCount) {
      queueMicrotask(() => tryResolve(qc.getQueryState<SettingsView>(qk.settings)));
    }
    return () => {
      handled = true;
      unsub();
    };
  }, [pending, qc]);
}

function resolveRootDownloadUrls(identity: { services: { root?: string | null; downloads?: string | null; downloads_http?: string | null } } | undefined) {
  const rootBase = stripTrailingSlashes(
    identity?.services.root ?? identity?.services.downloads ?? identity?.services.downloads_http ?? "",
  );
  return {
    crtHref: rootBase ? `${rootBase}/lanca/ca.crt` : null,
    pemHref: rootBase ? `${rootBase}/lanca/ca.pem` : null,
    httpFallback: identity?.services.downloads_http
      ? `${stripTrailingSlashes(identity.services.downloads_http)}/lanca/ca.crt`
      : null,
  };
}

function resolveExternalRotationState(
  externalRotation: ExternalRotationState | null,
  needsDownload: boolean,
  rotatedRoot: { fingerprint: string; pem: string } | null,
  viewFingerprint: string,
): { effective: ExternalRotationState | null; pending: boolean } {
  const supersededByView =
    needsDownload && rotatedRoot !== null && Boolean(viewFingerprint) && rotatedRoot.fingerprint !== viewFingerprint;
  const effective: ExternalRotationState | null =
    externalRotation ??
    (supersededByView
      ? {
          previous: rotatedRoot.fingerprint,
          current: viewFingerprint,
          supersededOwn: rotatedRoot.fingerprint,
        }
      : null);
  return {
    effective,
    pending: effective !== null && viewFingerprint !== effective.current,
  };
}

function RotationErrorBanner({
  error,
  lostAnswerPending,
  refreshing,
  onRetryRefresh,
}: Readonly<{
  error: string;
  lostAnswerPending: boolean;
  refreshing: boolean;
  onRetryRefresh: () => void;
}>) {
  return (
    <div role="alert">
      <Note severity="critical" title="Rotation failed">
        <p>{error}</p>
        {lostAnswerPending && (
          <div className="live-conflict-actions">
            <button type="button" className="action secondary" disabled={refreshing} onClick={onRetryRefresh}>
              {refreshing ? "Retrying…" : "Retry refresh"}
            </button>
          </div>
        )}
      </Note>
    </div>
  );
}

function StaleRootBanner({
  staleRoot,
  missingCurrent,
  refreshing,
  refreshError,
  onRetryRefresh,
  onReload,
}: Readonly<{
  staleRoot: StaleRoot;
  missingCurrent: boolean;
  refreshing: boolean;
  refreshError: unknown;
  onRetryRefresh: () => void;
  onReload: () => void;
}>) {
  return (
    <div role="alert">
      <Note severity="warning" title="LAN CA root changed elsewhere">
        <p>{staleRoot.message}</p>
        {missingCurrent && (
          <p>
            Current LAN CA details could not be refreshed from Core, so your edits are kept until current state loads.
            {refreshError != null ? ` (${errorMessage(refreshError)})` : ""}
          </p>
        )}
        <div className="live-conflict-actions">
          {missingCurrent ? (
            <button type="button" className="action secondary" disabled={refreshing} onClick={onRetryRefresh}>
              {refreshing ? "Retrying…" : "Retry refresh"}
            </button>
          ) : (
            <button type="button" className="action secondary" onClick={onReload}>
              Reload root state
            </button>
          )}
        </div>
      </Note>
    </div>
  );
}

function LanCaRotationSection({
  webTls,
  displayedZones,
  zonesEdited,
  zonesSetChanged,
  zoneIssue,
  error,
  lostAnswerPending,
  refreshing,
  staleRoot,
  staleRootMissingCurrent,
  staleSettings,
  conflictRefreshError,
  reviewSnapshot,
  rootDrifted,
  hostImpact,
  reviewDetail,
  pending,
  rotationDisabled,
  onZonesChange,
  onRetryRefresh,
  onResetDraft,
  onOverwrite,
  onPrimaryAction,
}: Readonly<{
  webTls: WebTlsMode;
  displayedZones: string;
  zonesEdited: boolean;
  zonesSetChanged: boolean;
  zoneIssue: string | null;
  error: string;
  lostAnswerPending: boolean;
  refreshing: boolean;
  staleRoot: StaleRoot | null;
  staleRootMissingCurrent: boolean;
  staleSettings: StaleSettings | null;
  conflictRefreshError: unknown;
  reviewSnapshot: ReviewSnapshot | null;
  rootDrifted: boolean;
  hostImpact: ZoneHostImpact;
  reviewDetail: string;
  pending: boolean;
  rotationDisabled: boolean;
  onZonesChange: (next: string) => void;
  onRetryRefresh: () => void;
  onResetDraft: () => void;
  onOverwrite: () => void;
  onPrimaryAction: () => void;
}>) {
  const reviewing = reviewSnapshot !== null;
  return (
    <section>
      <h2>
        <Globe size={16} />
        Permitted zones and rotation
      </h2>
      <p>
        Changing permitted zones or rotating the root replaces the LAN CA certificate.{" "}
        {webTls === "managed"
          ? "Core reissues its managed HTTPS certificate and gateways renew their DoH and DoT certificates."
          : "Gateways renew their managed DoH and DoT certificates."}
      </p>
      <label className="field">
        <span>Permitted zones</span>
        <input
          data-unsaved={zonesEdited || undefined}
          aria-label="Permitted zones"
          spellCheck={false}
          value={displayedZones}
          onChange={(e) => onZonesChange(e.target.value)}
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
        <RotationErrorBanner
          error={error}
          lostAnswerPending={lostAnswerPending}
          refreshing={refreshing}
          onRetryRefresh={onRetryRefresh}
        />
      )}
      {staleRoot && (
        <StaleRootBanner
          staleRoot={staleRoot}
          missingCurrent={staleRootMissingCurrent}
          refreshing={refreshing}
          refreshError={conflictRefreshError}
          onRetryRefresh={onRetryRefresh}
          onReload={onResetDraft}
        />
      )}
      {staleSettings && (
        <SettingsConflictBanner
          conflict={staleSettings}
          saving={pending}
          retrying={refreshing}
          refreshError={conflictRefreshError}
          onRetryRefresh={onRetryRefresh}
          warnings={
            <>
              <Note severity="warning" title="Root rotation impact">
                <p>{reviewDetail}</p>
              </Note>
              <ZoneHostnameWarning impact={hostImpact} webTls={webTls} overwrite />
            </>
          }
          onReload={onResetDraft}
          onOverwrite={onOverwrite}
        />
      )}
      {rootDrifted && (
        <div role="alert">
          <Note severity="warning" title="LAN CA root changed while confirming">
            <p>
              Another change replaced the LAN CA root while this confirmation was open. Review the current fingerprint
              above before rotating again.
            </p>
          </Note>
        </div>
      )}
      {reviewSnapshot && !rootDrifted && !staleSettings && (
        <>
          <Note severity="warning" title="Confirm root certificate replacement">
            <p>
              {reviewConfirmationLead(reviewSnapshot)}
              <code>{reviewSnapshot.from.slice(0, 22)}…</code>). {reviewDetail} Offline gateways renew when they
              reconnect.
            </p>
          </Note>
          <ZoneHostnameWarning impact={hostImpact} webTls={webTls} />
        </>
      )}
      <div className="row">
        {(reviewing || zonesEdited) && (
          <button type="button" className="action secondary" disabled={pending} onClick={onResetDraft}>
            Cancel
          </button>
        )}
        <button
          type="button"
          className={"action " + (reviewing && !rootDrifted ? "primary" : "secondary")}
          disabled={rotationDisabled}
          onClick={onPrimaryAction}
        >
          {rotationButtonLabel(pending, reviewing, rootDrifted, zonesSetChanged, zonesEdited)}
        </button>
      </div>
    </section>
  );
}

function LanCaEditor({
  view,
  refreshError,
  refreshing,
  onRetryRefresh,
  onPendingRootChange,
  go,
}: Readonly<{
  view: SettingsView;
  refreshError: unknown;
  refreshing: boolean;
  onRetryRefresh: () => Promise<SettingsView | null>;
  onPendingRootChange: (pending: boolean) => void;
  go: Go;
}>) {
  const qc = useQueryClient();
  const settingsUpdateCount = qc.getQueryState<SettingsView>(qk.settings)?.dataUpdateCount ?? 0;
  const { identity, notify } = useLiveSession();
  const rotateLanca = useRotateLanca();
  const currentZones = useMemo(() => normalizeZonesArray(view.lanca.zones), [view.lanca.zones]);
  const currentFp = view.lanca.fingerprint || identity?.lanca_fingerprint || "";
  const clockSynced = view.lanca.clock_synced;
  const webTls = resolveRunningWebTls(view.lanca.web_tls, view.settings.web?.tls, identity?.plain_http);

  const [zonesText, setZonesText] = useState<string | null>(null);
  const [editBaseVersion, setEditBaseVersion] = useState<string | null>(null);
  const [reviewSnapshot, setReviewSnapshot] = useState<ReviewSnapshot | null>(null);
  const [needsDownload, setNeedsDownload] = useState(false);
  const [rotatedFrom, setRotatedFrom] = useState<string | null>(null);
  const [rotatedRoot, setRotatedRoot] = useState<{ fingerprint: string; pem: string } | null>(null);
  const [externalRotation, setExternalRotation] = useState<ExternalRotationState | null>(null);
  const [postRotationImpact, setPostRotationImpact] = useState<ZoneHostImpact | null>(null);
  const [error, setError] = useState("");
  const [staleRootState, setStaleRootState] = useState<{ error: StaleRoot; updateCount: number } | null>(null);
  const [staleSettingsState, setStaleSettingsState] = useState<{ error: StaleSettings; updateCount: number } | null>(
    null,
  );
  const [conflictRefreshError, setConflictRefreshError] = useState<unknown>(null);
  const [lostAnswerPending, setLostAnswerPending] = useState<LostAnswerPending | null>(null);
  const [openedLoc] = useState(() => ({
    protocol: window.location.protocol,
    hostname: window.location.hostname,
    port: window.location.port,
    origin: window.location.origin,
  }));

  const ownRotationRef = useRef<{ from: string; to: string | null; inFlight: boolean } | null>(null);
  const needsDownloadRef = useRef(needsDownload);
  const currentFpRef = useRef(currentFp);

  useEffect(() => {
    needsDownloadRef.current = needsDownload;
    currentFpRef.current = currentFp;
  }, [needsDownload, currentFp]);

  useEffect(() => {
    onPendingRootChange(needsDownload || lostAnswerPending !== null);
  }, [needsDownload, lostAnswerPending, onPendingRootChange]);

  useEffect(() => () => onPendingRootChange(false), [onPendingRootChange]);

  useUiEvent((ev) => {
    if (ev.type !== "lanca") return;
    const rotated = lancaEventOf(ev.data);
    if (!rotated) return;
    const own = ownRotationRef.current;
    if (own && (own.to === rotated.current || ((own.inFlight || own.to === null) && own.from === rotated.previous))) {
      own.to = rotated.current;
      return;
    }
    setExternalRotation({
      previous: rotated.previous,
      current: rotated.current,
      supersededOwn: needsDownloadRef.current ? currentFpRef.current : null,
    });
    if (needsDownloadRef.current) {
      setRotatedFrom(rotated.previous);
    }
    setRotatedRoot((prev) => (prev?.fingerprint === rotated.current ? prev : null));
  });

  useLostRotationRecovery(lostAnswerPending, (pendingLost, fresh) => {
    setLostAnswerPending(null);
    setConflictRefreshError(null);
    if (fresh.lanca.fingerprint && fresh.lanca.fingerprint !== pendingLost.from) {
      ownRotationRef.current = { from: pendingLost.from, to: fresh.lanca.fingerprint, inFlight: false };
      recordRotationSuccess(pendingLost.snap, fresh);
      notify("LAN CA root rotated after connection drop — download the new root");
      return;
    }
    setError("Current LAN CA state loaded and the root is unchanged. Review your settings before retrying rotation.");
  });

  const { effective: effectiveExternalRotation, pending: externalRotationPending } = resolveExternalRotationState(
    externalRotation,
    needsDownload,
    rotatedRoot,
    view.lanca.fingerprint,
  );

  const staleRoot = useMemo(() => {
    if (!staleRootState) return null;
    if (staleRootState.error.current !== null || settingsUpdateCount <= staleRootState.updateCount) {
      return staleRootState.error;
    }
    return new StaleRoot(staleRootState.error.refusal, view);
  }, [staleRootState, settingsUpdateCount, view]);

  const staleSettings = useMemo(() => {
    if (!staleSettingsState) return null;
    if (staleSettingsState.error.current !== null || settingsUpdateCount <= staleSettingsState.updateCount) {
      return staleSettingsState.error;
    }
    return new StaleSettings(staleSettingsState.error.refusal, view);
  }, [staleSettingsState, settingsUpdateCount, view]);

  const displayedZones = zonesText ?? currentZones.join(", ");
  const proposed = normalizeZonesInput(displayedZones);
  const zonesSetChanged = !sameZonesList(proposed, currentZones);
  const zonesOrderChanged = !sameOrderedZones(proposed, currentZones);
  const zonesEdited = zonesSetChanged || zonesOrderChanged;
  const zoneIssue = validateZonesDraft(proposed, view);
  const reviewing = reviewSnapshot !== null;
  const rootDrifted = reviewSnapshot !== null && reviewSnapshot.from !== currentFp;
  const availablePem = view.lanca.pem || (rotatedRoot?.fingerprint === currentFp ? rotatedRoot.pem : "");
  const { validRoot, readyRoot, rootError, subtleUnavailable, displayFp } = useCheckedRoot(availablePem, currentFp);
  const hostImpact = computeZoneHostImpact(view, currentZones, reviewSnapshot?.proposed ?? proposed, openedLoc);
  const copy = listenerRotationCopy(webTls, view.settings.web?.tls);

  const { crtHref, pemHref, httpFallback } = resolveRootDownloadUrls(identity);

  const edgeDnsName = view.settings.edge_dns?.name?.trim() ?? "";
  const groupedListeners = groupListenersByEdge(view.lanca.listeners);

  const staleRootMissingCurrent = staleRoot !== null && staleRoot.current === null;
  const staleSettingsMissingCurrent = staleSettings !== null && staleSettings.current === null;
  const hideDownloads = externalRotationPending || staleRootMissingCurrent || lostAnswerPending !== null;
  const staleCacheMessage = computeStaleCacheMessage({
    lostAnswerPending: lostAnswerPending !== null,
    staleRootMissingCurrent,
    staleSettingsMissingCurrent,
    externalRotationPending,
    refreshError,
  });

  function resetDraft() {
    setZonesText(null);
    setEditBaseVersion(null);
    setReviewSnapshot(null);
    setError("");
    setStaleRootState(null);
    setStaleSettingsState(null);
    setConflictRefreshError(null);
    setLostAnswerPending(null);
  }

  function recordRotationSuccess(snap: ReviewSnapshot, result: SettingsView) {
    const changed = result.lanca.fingerprint !== snap.from;
    const nextZones = normalizeZonesArray(result.lanca.zones);
    const impactAfter = computeZoneHostImpact(result, snap.previousZones, nextZones, openedLoc);
    setRotatedFrom(changed ? snap.from : null);
    setExternalRotation(null);
    if (changed && result.lanca.pem) {
      setRotatedRoot({ fingerprint: result.lanca.fingerprint, pem: result.lanca.pem });
    }
    setPostRotationImpact(impactAfter.willChange ? impactAfter : null);
    setNeedsDownload(changed);
    resetDraft();
    return changed;
  }

  async function retrySettingsRefresh() {
    setConflictRefreshError(null);
    const fresh = await onRetryRefresh();
    if (!fresh) {
      setConflictRefreshError(new Error("Could not refresh current settings from Core."));
    }
  }

  function applyRotationOutcome(outcome: RotationErrorOutcome, snap: ReviewSnapshot) {
    const currentUpdateCount = qc.getQueryState<SettingsView>(qk.settings)?.dataUpdateCount ?? settingsUpdateCount;
    switch (outcome.kind) {
      case "stale_root":
        setStaleRootState({ error: outcome.error, updateCount: currentUpdateCount });
        setConflictRefreshError(null);
        setReviewSnapshot(null);
        return;
      case "stale_settings":
        setStaleSettingsState({ error: outcome.error, updateCount: currentUpdateCount });
        setConflictRefreshError(null);
        return;
      case "rotated_after_drop": {
        ownRotationRef.current = { from: snap.from, to: outcome.fingerprint, inFlight: false };
        recordRotationSuccess(snap, outcome.view);
        notify("LAN CA root rotated after connection drop — download the new root");
        return;
      }
      case "lost_unconfirmed":
        setLostAnswerPending({ from: snap.from, snap, updateCount: currentUpdateCount });
        setReviewSnapshot(null);
        setError(outcome.message);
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
    setStaleRootState(null);
    setStaleSettingsState(null);
    setConflictRefreshError(null);
    setLostAnswerPending(null);
    ownRotationRef.current = { from: snap.from, to: null, inFlight: true };
    try {
      const result = await rotateLanca.mutateAsync({
        from: snap.from,
        zones: snap.zonesEdited ? snap.proposed : undefined,
        baseVersion: overwriteSettings ? undefined : snap.baseVersion,
      });
      ownRotationRef.current = { from: snap.from, to: result.lanca.fingerprint, inFlight: false };
      const changed = recordRotationSuccess(snap, result);
      notify(changed ? "LAN CA root rotated — download the new root certificate" : "LAN CA root unchanged");
    } catch (e) {
      ownRotationRef.current.inFlight = false;
      applyRotationOutcome(classifyRotationError(e, snap.from, webTls), snap);
    }
  }

  const rotationDisabled = isRotationActionDisabled({
    zoneIssue,
    clockSynced,
    pending: rotateLanca.isPending,
    staleRootMissingCurrent,
    staleSettingsMissingCurrent,
    lostAnswerPending: lostAnswerPending !== null,
    externalRotationPending,
  });

  return (
    <div className="browser-integration admin-page">
      <LanCaRootSection
        view={view}
        webTls={webTls}
        currentFp={displayFp}
        clockSynced={clockSynced}
        needsDownload={needsDownload}
        rotatedFrom={rotatedFrom}
        externalRotation={effectiveExternalRotation}
        externalRotationPending={externalRotationPending}
        postRotationImpact={postRotationImpact}
        staleCacheMessage={staleCacheMessage}
        refreshing={refreshing}
        hideDownloads={hideDownloads}
        hasAvailablePem={Boolean(availablePem)}
        validRoot={validRoot}
        readyRoot={readyRoot}
        rootError={rootError}
        subtleUnavailable={subtleUnavailable}
        pemHref={pemHref}
        crtHref={crtHref}
        httpFallback={httpFallback}
        onRetryRefresh={() => void retrySettingsRefresh()}
        onDismissExternalRotation={() => setExternalRotation(null)}
        onDismissPostRotationImpact={() => setPostRotationImpact(null)}
        onDownloadRequested={() =>
          notify(
            needsDownload
              ? "Replacement root download requested — confirm once saved"
              : "Root certificate download requested",
          )
        }
        onConfirmDownloaded={() => {
          setNeedsDownload(false);
          setRotatedRoot(null);
          setExternalRotation(null);
          notify("Replacement root confirmed");
        }}
      />

      <LanCaGatewaySection edgeDnsName={edgeDnsName} groupedListeners={groupedListeners} go={go} />

      <LanCaRotationSection
        webTls={webTls}
        displayedZones={displayedZones}
        zonesEdited={zonesEdited}
        zonesSetChanged={zonesSetChanged}
        zoneIssue={zoneIssue}
        error={error}
        lostAnswerPending={lostAnswerPending !== null}
        refreshing={refreshing}
        staleRoot={staleRoot}
        staleRootMissingCurrent={staleRootMissingCurrent}
        staleSettings={staleSettings}
        conflictRefreshError={conflictRefreshError}
        reviewSnapshot={reviewSnapshot}
        rootDrifted={rootDrifted}
        hostImpact={hostImpact}
        reviewDetail={copy.reviewDetail}
        pending={rotateLanca.isPending}
        rotationDisabled={rotationDisabled}
        onZonesChange={(next) => {
          setZonesText(next);
          if (editBaseVersion === null) setEditBaseVersion(view.version);
          setReviewSnapshot(null);
          setError("");
          if (!staleRootMissingCurrent) setStaleRootState(null);
          if (!staleSettingsMissingCurrent) setStaleSettingsState(null);
          setConflictRefreshError(null);
        }}
        onRetryRefresh={() => void retrySettingsRefresh()}
        onResetDraft={resetDraft}
        onOverwrite={() => void runRotation(true)}
        onPrimaryAction={() => {
          if (!reviewing || rootDrifted) {
            setError("");
            setStaleRootState(null);
            setStaleSettingsState(null);
            setConflictRefreshError(null);
            setReviewSnapshot({
              from: currentFp,
              baseVersion: editBaseVersion ?? view.version,
              proposed,
              zonesSetChanged,
              zonesEdited,
              previousZones: currentZones,
            });
            return;
          }
          void runRotation(false);
        }}
      />
    </div>
  );
}

export function LiveLanCaPage({
  go,
  onPendingRootChange = NOOP_PENDING_ROOT,
}: Readonly<{ go: Go; onPendingRootChange?: (pending: boolean) => void }>) {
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
      <LanCaEditor
        view={settingsQuery.data}
        refreshError={settingsQuery.isError ? settingsQuery.error : null}
        refreshing={settingsQuery.isFetching}
        onRetryRefresh={async () => {
          const res = await settingsQuery.refetch();
          return res.isError ? null : (res.data ?? null);
        }}
        onPendingRootChange={onPendingRootChange}
        go={go}
      />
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
