// Settings → Backup and restore (journey 6; terminology §5.5): "Export configuration" and
// "Restore configuration (replaces the current one)". An export is not an instance backup (#143),
// and the page says what it leaves out. A restore is destructive: the page says what it replaces,
// removes and keeps before anything is sent, asks for a fresh export of the current configuration
// first, and keeps the outcome on the page.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ApiError } from "@/api/errors";
import { restoreSent, resync, resyncForRestore, useUiEvent } from "@/api/events";
import { download } from "@/api/http";
import { answerLost, useEdges, useEntities, usePendingEdges, useSecrets, useSettings } from "@/api/queries";
import type { RestoreResult } from "@/api/types";
import { ImpactNote } from "@/components/patterns/impact";
import { Panel } from "@/components/patterns/page";
import { SafeText } from "@/components/patterns/text";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { formatBytes, formatTime, parseDuration } from "@/lib/format";
import { withoutBom } from "@/lib/import-file";
import { deepEqual } from "@/lib/merge";
import { escapeControl } from "@/lib/text";
import { entryKind } from "@/features/networks/model";
import { HEAD_SCAN_BUDGET, MAX_EXPORT_BYTES, PREVIEW_MAX_BYTES, exportRefusal, normalZones, readRestorePreview, scanExportRoot, type ExportScan, type RestorePreview } from "./export-file";
import { SETTING, defaultOf } from "./model";
import { RestoreFailure, sendRestore } from "./restore-upload";

/** The export download of this page (one at a time): kept while the page moves between tabs, so its progress and Cancel stay reachable. */
interface ExportJob {
  phase: "idle" | "writing" | "downloading";
  received: number;
  total: number | null;
  error: unknown;
  cancelled: boolean;
  /** When this page last finished an export: what the restore asks for first. */
  doneAt: number | null;
  cancel: (() => void) | null;
}

let exportJob: ExportJob = { phase: "idle", received: 0, total: null, error: null, cancelled: false, doneAt: null, cancel: null };
const exportListeners = new Set<() => void>();

function setExportJob(patch: Partial<ExportJob>) {
  exportJob = { ...exportJob, ...patch };
  for (const l of [...exportListeners]) l();
}

function useExportJob(): ExportJob {
  return React.useSyncExternalStore(
    (cb) => {
      exportListeners.add(cb);
      return () => void exportListeners.delete(cb);
    },
    () => exportJob,
  );
}

/** For tests: a page that never exported. */
export function resetExportJob() {
  exportJob = { phase: "idle", received: 0, total: null, error: null, cancelled: false, doneAt: null, cancel: null };
}

/**
 * Downloads the export: core writes it from one snapshot (`writing`), then it arrives
 * (`downloading`, against core's Content-Length). Cancel stops the request or the body, which
 * closes the connection: core frees its one export slot when the stream ends.
 */
async function startExport() {
  if (exportJob.phase !== "idle") return;
  const ctrl = new AbortController();
  setExportJob({ phase: "writing", received: 0, total: null, error: null, cancelled: false, cancel: () => ctrl.abort() });
  try {
    await download("/config/export", undefined, `picket-config-${new Date().toISOString().slice(0, 10)}.json`, {
      signal: ctrl.signal,
      onProgress: (received, total) => setExportJob({ phase: "downloading", received, total }),
    });
    setExportJob({ doneAt: Date.now() });
  } catch (e) {
    if (ctrl.signal.aborted) setExportJob({ cancelled: true });
    else setExportJob({ error: e });
  } finally {
    setExportJob({ phase: "idle", cancel: null });
  }
}

function exportProgress(j: ExportJob): string {
  if (j.total === null || j.total === 0) return `${formatBytes(j.received)} so far`;
  return `${formatBytes(j.received)} of ${formatBytes(j.total)} (${Math.floor((j.received / j.total) * 100)} %)`;
}

/**
 * What a screen reader is told while the export arrives: the quarter reached, so it speaks a few
 * times and not with every megabyte. Without a size to measure against, only that it is arriving.
 */
function exportAnnouncement(j: ExportJob): string {
  if (j.phase === "writing") return "Core is writing the export.";
  if (j.phase !== "downloading") return "";
  if (j.total === null || j.total === 0) return "The export is downloading.";
  const quarter = Math.min(3, Math.floor((j.received / j.total) * 4)) * 25;
  return quarter === 0 ? "The export is downloading." : `${quarter} % of the export has arrived.`;
}

function ExportPanel() {
  const job = useExportJob();
  const busy = job.phase !== "idle";
  return (
    <Panel
      title="Export configuration"
      description="One JSON file with the configuration: profiles, devices' client entries, listeners, upstreams, feeds with the files of manual feeds, bundles, providers and settings, and with it the alerts and their evidence, the feed check history and the change history."
    >
      <div className="space-y-3">
        <div className="rounded-md border bg-muted/40 p-3 text-body">
          <p className="font-medium">An export is not a full backup. It does not contain:</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5">
            <li>the values of secrets (only their names)</li>
            <li>this server's identity and the LAN CA with its keys</li>
            <li>the administrator password</li>
            <li>the query log, charts and other recorded data</li>
          </ul>
          <p className="mt-1 text-small text-muted-foreground">A new server restored from an export is a different server to its edges and devices: edges must be added again, and devices must trust a new LAN CA.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="outline" disabled={busy} onClick={() => void startExport()}>
            {job.phase === "writing" ? "Core is writing the export…" : job.phase === "downloading" ? "Downloading the export…" : "Export configuration"}
          </Button>
          {busy && (
            <Button type="button" variant="ghost" onClick={() => job.cancel?.()}>
              Cancel the export
            </Button>
          )}
          {/* The figure changes with every megabyte: it is for the eye. What is announced is below. */}
          {job.phase === "downloading" && (
            <span className="text-small tabular-nums text-muted-foreground" aria-hidden data-slot="export-progress">
              {exportProgress(job)}
            </span>
          )}
          <span role="status" className="sr-only" data-slot="export-announcement">
            {exportAnnouncement(job)}
          </span>
        </div>
        <p className="text-small text-muted-foreground">At most 1 GiB. The page holds the whole file in memory until the browser saves it, so a very large export is best made on a desktop browser.</p>
        {!busy && job.doneAt !== null && job.error === null && (
          <p role="status" className="text-body text-ok-foreground" data-slot="export-done">
            Exported at {formatTime(job.doneAt)}. The file is in this browser's downloads.
          </p>
        )}
        {!busy && job.cancelled && (
          <p role="status" className="text-body text-muted-foreground">
            The export was cancelled. No file was saved.
          </p>
        )}
        {job.error !== null && (
          <div role="alert" data-slot="export-error" className="rounded-md border border-critical/40 bg-critical-surface p-3 text-body">
            <p className="font-medium text-critical-foreground">The configuration was not exported</p>
            <p className="mt-0.5 break-words">
              <SafeText>{exportRefusal(job.error, "export")}</SafeText>
            </p>
          </div>
        )}
      </div>
    </Panel>
  );
}

/** Core's refusals of a restore: nothing was changed (400 a bad request, 408 the upload stalled, 409 busy, 413 too large, 422 a bad document, 507 no room). */
const RESTORE_REFUSED = new Set([400, 401, 403, 408, 409, 413, 422, 429, 507]);

/** The access settings whose restored value decides whether this browser still reaches Picket. */
const ACCESS_KEYS = ["web.port", "web.tls", "web.cert_file", "web.key_file", "web.names", "web.addresses", "web.allow_networks"];
/** The sign-in limits: a shorter one in the file can end this browser's sign-in. */
const SESSION_KEYS = ["web.session_lifetime", "web.session_idle"];

/** The addresses the named networks hold, as a set (MAC addresses do not apply to the web port). */
function addressesOf(refs: unknown, networks: readonly { id?: string | null; entries: string[] }[]): string[] {
  if (!Array.isArray(refs)) return [];
  const entries = refs.flatMap((r: { network?: unknown }) => networks.find((n) => n.id === r.network)?.entries ?? []);
  return [...new Set(entries.filter((e) => entryKind(e) !== "mac").map((e) => e.trim().toLowerCase()))].sort((a, b) => a.localeCompare(b));
}

const list = (names: string[], max = 6) => `${names.slice(0, max).map(escapeControl).join(", ")}${names.length > max ? ` and ${names.length - max} more` : ""}`;

function settingAt(settings: unknown, key: string): unknown {
  let cur = settings;
  for (const k of key.split(".")) {
    cur = cur !== null && typeof cur === "object" && Object.hasOwn(cur, k) ? (cur as Record<string, unknown>)[k] : undefined;
  }
  return cur === undefined ? defaultOf(key) : cur;
}

/**
 * What a restore of the chosen file does to what core has now, as far as the page can tell by
 * comparing the two. Each list that could not be read is said to be unknown, never empty.
 */
function useRestoreImpact(preview: RestorePreview | null | undefined) {
  const secrets = useSecrets();
  const edges = useEdges();
  const pending = usePendingEdges();
  const settings = useSettings();
  const networks = useEntities("networks");
  const lines: React.ReactNode[] = [];
  const unknown: string[] = [];
  let zones: { file: string[]; now: string[] } | null = null;
  if (preview) {
    if (secrets.data) {
      const named = preview.secrets.map((s) => s.name);
      // Only core's own store is replaced by a restore; other sources keep what they hold.
      const gone = secrets.data.filter((s) => s.source === "local" && !named.includes(s.name)).map((s) => s.name);
      // A value written into the file is stored (an export never writes one: it was added by hand).
      const carried = preview.secrets.filter((s) => s.hasValue).map((s) => s.name);
      // Named without a value: keeps the stored value, and has none when nothing is stored.
      const fresh = preview.secrets.filter((s) => !s.hasValue && !secrets.data.some((x) => x.name === s.name && x.has_value)).map((s) => s.name);
      if (carried.length > 0) lines.push(<><strong>{carried.length === 1 ? "1 secret takes the value written in the file" : `${carried.length} secrets take the values written in the file`}</strong>, over the stored value where there is one: {list(carried)}. An export never contains values; these were added to the file, which holds them in clear.</>);
      if (gone.length > 0) lines.push(<><strong>{gone.length === 1 ? "1 stored secret is deleted" : `${gone.length} stored secrets are deleted`}</strong> with {gone.length === 1 ? "its value" : "their values"}, because the file does not name {gone.length === 1 ? "it" : "them"}: {list(gone)}.</>);
      if (fresh.length > 0) lines.push(<>{fresh.length === 1 ? "1 secret the file names has" : `${fresh.length} secrets the file names have`} no value here: {list(fresh)}. What uses {fresh.length === 1 ? "it" : "them"} cannot sign in to its service until you set the value under Secrets.</>);
      if (gone.length === 0 && fresh.length === 0 && carried.length === 0) lines.push("Every stored secret is named in the file and keeps its value.");
    } else unknown.push("which stored secrets the file leaves out");
    if (edges.data) {
      const gone = edges.data.filter((e) => !preview.edges.some((x) => x.id === e.id)).map((e) => e.name || e.id || "");
      if (gone.length > 0) lines.push(<><strong>{gone.length === 1 ? "1 edge is removed" : `${gone.length} edges are removed`}</strong> because the file does not contain {gone.length === 1 ? "it" : "them"}: {list(gone)}. Core then refuses {gone.length === 1 ? "its" : "their"} connections; {gone.length === 1 ? "it keeps" : "they keep"} filtering with the configuration last applied until added again. {gone.length === 1 ? "Its" : "Their"} temporary allows and the requests waiting for {gone.length === 1 ? "it" : "them"} go too.</>);
      else lines.push("Every edge of this server is in the file.");
    } else unknown.push("which edges the file leaves out");
    if (pending.data && pending.data.length > 0) lines.push(`${pending.data.length === 1 ? "1 edge key waiting for approval is" : `${pending.data.length} edge keys waiting for approval are`} dropped. An edge that still tries to connect shows up again.`);
    if (settings.data) {
      const inFile = (k: string) => (Object.hasOwn(preview.settings, k) ? preview.settings[k] : undefined) ?? defaultOf(k);
      // The same names may hold other addresses in the file: the built-in ones never differ.
      const fileNetworks = [...preview.networks, ...(networks.data ?? []).filter((n) => n.system)];
      const sameAddresses = (k: string) => k !== "web.allow_networks" || !networks.data || deepEqual(addressesOf(inFile(k), fileNetworks), addressesOf(settingAt(settings.data.settings, k), networks.data));
      if (!networks.data && !networks.isPending) unknown.push("whether the networks that may open this page hold the same addresses in the file");
      const differ = ACCESS_KEYS.filter((k) => !deepEqual(inFile(k), settingAt(settings.data.settings, k)) || !sameAddresses(k));
      const shorter = SESSION_KEYS.filter((k) => {
        const fileVal = inFile(k);
        const nowVal = settingAt(settings.data.settings, k);
        const file = typeof fileVal === "string" ? parseDuration(fileVal) : null;
        const now = typeof nowVal === "string" ? parseDuration(nowVal) : null;
        return file !== null && now !== null && file < now;
      });
      if (shorter.length > 0) lines.push(<><strong>This browser may be signed out.</strong> The file's sign-in limits are shorter than the current ones ({shorter.map((k) => SETTING[k]?.label ?? k).join(", ")}), and they apply to sign-ins that are already open.</>);
      if (differ.length > 0)
        lines.push(
          <>
            <strong>This browser may lose access.</strong> The file's access settings differ from the current ones ({differ.map((k) => SETTING[k]?.label ?? k).join(", ")}). After the restore, Picket is reached the way the file says, in part only after picket-core restarts.
          </>,
        );
      const rawZones = Object.hasOwn(preview.settings, "lanca.zones") ? preview.settings["lanca.zones"] : defaultOf("lanca.zones");
      const fileZones = Array.isArray(rawZones) && rawZones.every((z): z is string => typeof z === "string") ? rawZones : null;
      // Compared as core compares them (lanca::same_zones): a file core would take is not refused here.
      if (fileZones && !deepEqual(normalZones(fileZones), normalZones(settings.data.lanca.zones))) zones = { file: fileZones, now: settings.data.lanca.zones };
    } else unknown.push("whether the file's access settings and LAN CA zones match this server's");
  }
  return { lines, unknown, zones, loading: !!preview && (secrets.isPending || edges.isPending || pending.isPending || settings.isPending || networks.isPending) };
}

type RestoreOutcome =
  | { state: "restored"; result: RestoreResult; at: number }
  | { state: "refused"; error: unknown; at: number }
  /** The request ended before the whole file had been sent: core cannot have started. */
  | { state: "not-sent"; error: unknown; at: number }
  /** The whole file was sent and no answer of core's came. `seen`: core has reported a restore since the file went. */
  | { state: "unknown"; error: unknown; at: number; seen: boolean };

function RestorePanel({ draftDirty }: { draftDirty: boolean }) {
  const qc = useQueryClient();
  const job = useExportJob();
  const input = React.useRef<HTMLInputElement>(null);
  const [file, setFile] = React.useState<File | null>(null);
  const [read, setRead] = React.useState<{ file: File; head: ExportScan; preview: RestorePreview | null } | null>(null);
  const [withoutExport, setWithoutExport] = React.useState(false);
  const [confirming, setConfirming] = React.useState(false);
  const [outcome, setOutcome] = React.useState<RestoreOutcome | null>(null);
  // Core's `restore` events since this page's restore was sent: one that came before the request
  // failed is this restore's as much as one that comes after.
  const restoreEvents = React.useRef(0);
  // The outcome takes the focus when it arrives: the button that started the restore is disabled
  // or gone by then, and the outcome is what to read next.
  const outcomeRef = React.useRef<HTMLLIElement>(null);
  const outcomeAt = outcome?.at;
  React.useEffect(() => {
    if (outcomeAt !== undefined) outcomeRef.current?.focus();
  }, [outcomeAt]);
  // The file's top level (read incrementally, never the whole file) and, when it is small enough
  // to parse here, the parts compared with the current configuration.
  React.useEffect(() => {
    if (!file) return;
    let live = true;
    void scanExportRoot(file)
      .catch((): ExportScan => ({ kind: "unknown" }))
      .then(async (head) => ({ file, head, preview: head.kind === "export" || head.kind === "unknown" ? await readRestorePreview(file) : null }))
      .then((r) => live && setRead(r));
    return () => {
      live = false;
    };
  }, [file]);
  const scanned = file && read?.file === file ? read : null;
  const head = scanned?.head ?? null;
  const impact = useRestoreImpact(scanned?.preview);
  const tooLarge = !!file && file.size > MAX_EXPORT_BYTES;
  const notAnExport = head?.kind === "feed-export" || head?.kind === "not-object" || head?.kind === "no-format";
  const exportedHere = job.doneAt !== null;
  const restore = useMutation({
    // The file goes as it is, read once when sent, without a BOM (core reads the body as JSON).
    mutationFn: async (f: File) => {
      let body: Blob;
      try {
        body = await withoutBom(f);
      } catch {
        throw new RestoreFailure(new ApiError(0, "unreadable", "The browser could not read the file: it may have been changed, moved or deleted since it was chosen. Choose it again."), false);
      }
      return sendRestore(body);
    },
    onMutate: () => {
      setOutcome(null);
      restoreEvents.current = 0;
      // Where the event socket stands as the restore goes (its answer's resyncForRestore).
      return restoreSent();
    },
    onSuccess: (r, _f, sent) => {
      setOutcome({ state: "restored", result: r, at: Date.now() });
      // Core now has only the file's data: everything cached is read again. Core's `restore` event
      // does the same in every tab, but this tab's socket may be down, so it re-reads on the
      // answer too, once for both: the answer carries the restore's generation, as its event does.
      resyncForRestore(qc, r.generation, sent);
    },
    onError: (e) => {
      const failure = e instanceof RestoreFailure ? e : null;
      const error = failure?.error ?? e;
      // Core's refusals, and its own 503 (not a proxy's): the restore did not start.
      if (error instanceof ApiError && (RESTORE_REFUSED.has(error.status) || (error.status === 503 && !answerLost(error)))) {
        setOutcome({ state: "refused", error, at: Date.now() });
        return;
      }
      // No answer of core's. Core starts a restore only once it has the whole document, so a
      // request that ended before the last byte was sent changed nothing. The browser reports
      // what was sent a moment after it was, so a restore core has reported since the file went
      // (below, and in the listener) still overrules this.
      if (failure && !failure.bodySent && restoreEvents.current === 0) {
        setOutcome({ state: "not-sent", error, at: Date.now() });
        return;
      }
      // The whole file was sent, and the answer was lost or was not core's: the restore may have
      // run. Everything is read again as after a restore, and core's `restore` event settles it:
      // one that came while the request was still out counts as much as one that comes later.
      resync(qc, true);
      setOutcome({ state: "unknown", error, at: Date.now(), seen: restoreEvents.current > 0 });
    },
  });
  useUiEvent((ev) => {
    // Core's own event (not this page's re-read, which listeners hear as `resync`).
    if (ev.type !== "restore") return;
    restoreEvents.current += 1;
    // Core's word settles what the page could not know, and overrules what it concluded from
    // the upload's progress (a "not sent whole" whose last bytes had left after all).
    setOutcome((o) => (o?.state === "unknown" || o?.state === "not-sent" ? { state: "unknown", error: o.error, at: o.at, seen: true } : o));
  });
  const canRestore = !!file && !!head && !tooLarge && !notAnExport && !impact.zones && !impact.loading && (exportedHere || withoutExport) && !restore.isPending;
  const issues = outcome?.state === "refused" && outcome.error instanceof ApiError ? outcome.error.issues : [];
  return (
    <Panel
      title="Restore configuration (replaces the current one)"
      description="Everything in the current configuration is replaced by the file's. Nothing is merged, and a file with one broken reference is refused whole, before anything changes."
    >
      <ol className="space-y-5">
        <li className="space-y-2">
          <h3 className="text-body font-semibold">1. Choose the export file</h3>
          <input
            ref={input}
            type="file"
            accept=".json,application/json"
            aria-label="Export file to restore"
            disabled={restore.isPending}
            className="block w-full max-w-md text-body file:mr-3 file:rounded-md file:border file:border-input file:bg-background file:px-3 file:py-1.5 file:text-body"
            onChange={(e) => {
              setFile(e.target.files?.[0] ?? null);
              setOutcome(null);
            }}
          />
          {file && !head && <p className="text-small text-muted-foreground">Reading the file…</p>}
          {head?.kind === "export" && (
            <p className="text-body" data-slot="export-head" data-testid="export-head">
              A configuration export{head.coreVersion ? ` from picket-core ${escapeControl(head.coreVersion)}` : ""}
              {head.exportedAt ? `, written ${formatTime(head.exportedAt)}` : ""} (format {head.format}), {formatBytes(file?.size ?? 0)}.
            </p>
          )}
          {head?.kind === "feed-export" && <p role="alert" className="text-body text-critical-foreground">This is the export of one feed, not of the configuration. Import it under Feeds.</p>}
          {head?.kind === "not-object" && <p role="alert" className="text-body text-critical-foreground">This is not a configuration export: the file is not a JSON object.</p>}
          {head?.kind === "no-format" && <p role="alert" className="text-body text-critical-foreground">This is not a configuration export: it has no format_version at its top level.</p>}
          {head?.kind === "unknown" && (
            <p className="text-body text-attention-foreground" data-slot="export-head-unknown">
              The page could not find format_version at the file's top level (not in its first {formatBytes(HEAD_SCAN_BUDGET)}, or the file is cut short). Core checks it when you restore, and refuses a file it cannot read.
            </p>
          )}
          {tooLarge && <p role="alert" className="text-body text-critical-foreground">The file is larger than a configuration export can be (1 GiB).</p>}
        </li>
        {/* Once restored, what the restore "would do" is compared with the restored state and no
            longer says what it did: the outcome stands alone until another file is chosen. */}
        {file && head && !notAnExport && !tooLarge && outcome?.state !== "restored" && (
          <li className="space-y-3">
            <h3 className="text-body font-semibold">2. What the restore does</h3>
            {impact.zones && (
              <div role="alert" className="rounded-md border border-critical/40 bg-critical-surface p-3 text-body">
                <p className="font-medium text-critical-foreground">This file cannot be restored here yet</p>
                <p className="mt-0.5">
                  Its LAN CA zones ({list(impact.zones.file)}) differ from this server's ({list(impact.zones.now)}), and core refuses such a file. Change the zones on the{" "}
                  <Link to="/lan-ca" className="underline underline-offset-2">
                    LAN CA
                  </Link>{" "}
                  page first, which makes a new root every device must trust again, then restore.
                </p>
              </div>
            )}
            <ImpactNote
              title="Replaced or removed"
              lines={[
                "Profiles, client entries, listeners, upstreams, feeds, bundles, providers and settings are replaced by the file's. What exists now and is not in the file is gone.",
                ...impact.lines,
                "Alerts with their evidence, the change history and the feed check history are replaced by the file's.",
                "The query log, the charts, the feed download history, DNSSEC audit results, lookup verdicts and blocks, edge events, safety findings and warnings (resolved ones too) and everything queued are deleted. Core downloads the feeds and builds the bundles again, and finds again what still applies.",
                draftDirty && "Unsaved changes on the other Settings tabs are not part of the restore. They stay in the form on top of the restored settings: review them before saving.",
              ]}
            />
            {scanned?.preview === null && (
              <p className="text-body text-attention-foreground" data-slot="no-preview">
                {file.size > PREVIEW_MAX_BYTES ? `The file is larger than ${formatBytes(PREVIEW_MAX_BYTES)}, so the page did not look inside it` : "The page could not read the file's content"}: which secrets and edges it leaves out, and whether its access settings and LAN CA zones match this server's, is not known. Stored secrets the file does not name are deleted, and edges it does not contain are removed.
              </p>
            )}
            {impact.unknown.length > 0 && (
              <p className="text-body text-attention-foreground" data-slot="impact-unknown">
                Not known, because the current state could not be read: {impact.unknown.join("; ")}.
              </p>
            )}
            <ImpactNote
              title="Kept"
              lines={[
                "This server's identity, the LAN CA with its keys and the administrator password.",
                "The stored value of every secret the file names without a value of its own.",
                "For each edge the file contains: what it last reported, its temporary allows and the requests waiting for it.",
              ]}
            />
            <div className="space-y-2 rounded-md border p-3">
              <p className="text-body font-medium">Before you restore: export the current configuration</p>
              <p className="text-small text-muted-foreground">It is the only way back to what is here now.</p>
              {exportedHere ? (
                <p className="text-body text-ok-foreground" role="status">
                  Exported from this page at {formatTime(job.doneAt)}.
                </p>
              ) : (
                <>
                  <Button type="button" variant="outline" size="sm" disabled={job.phase !== "idle"} onClick={() => void startExport()}>
                    {job.phase === "idle" ? "Export the current configuration" : "Exporting…"}
                  </Button>
                  <label className="flex items-start gap-2 text-body">
                    <Checkbox checked={withoutExport} onCheckedChange={(c) => setWithoutExport(c === true)} className="mt-0.5" />
                    <span>Restore without a fresh export of the current configuration</span>
                  </label>
                </>
              )}
            </div>
            <Button type="button" variant="destructive" disabled={!canRestore} onClick={() => setConfirming(true)}>
              {restore.isPending ? "Restoring…" : "Restore configuration…"}
            </Button>
            {restore.isPending && (
              <p role="status" className="text-small text-muted-foreground">
                The file is being sent and core is restoring. Keep this page open: it cannot be cancelled from here.
              </p>
            )}
          </li>
        )}
        {outcome && (
          <li ref={outcomeRef} tabIndex={-1} className="space-y-2 rounded-md outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50" data-slot="restore-outcome" data-testid="restore-outcome" data-state={outcome.state}>
            <h3 className="text-body font-semibold">{outcome.state === "restored" ? "2. Outcome" : "3. Outcome"}</h3>
            {outcome.state === "restored" && (
              <div className="space-y-2">
                <div role="status" className="rounded-md border border-ok/40 bg-ok-surface p-3 text-body">
                  <p className="font-medium text-ok-foreground">Configuration restored · {formatTime(outcome.at)}</p>
                  <p className="mt-0.5">Core checks every feed provider right away. Until their feeds have been downloaded again, edges keep the bundle versions they run.</p>
                </div>
                {outcome.result.missing_secrets.length > 0 && (
                  <div role="alert" className="rounded-md border border-attention/50 bg-attention-surface p-3 text-body">
                    <p className="font-medium text-attention-foreground">{outcome.result.missing_secrets.length === 1 ? "1 secret has no value" : `${outcome.result.missing_secrets.length} secrets have no value`}</p>
                    <p className="mt-0.5">
                      {list(outcome.result.missing_secrets, 20)}. {outcome.result.missing_secrets.length === 1 ? "What uses it cannot sign in to its service until the value is set" : "What uses them cannot sign in to their services until the values are set"}:{" "}
                      <Link to="/secrets" className="font-medium underline underline-offset-2">
                        open Secrets
                      </Link>
                      .
                    </p>
                  </div>
                )}
                {outcome.result.warnings.length > 0 && (
                  <div role="alert" className="rounded-md border border-attention/50 bg-attention-surface p-3 text-body">
                    <p className="font-medium text-attention-foreground">Restored, with {outcome.result.warnings.length === 1 ? "a warning" : `${outcome.result.warnings.length} warnings`} from core</p>
                    <ul className="mt-1 list-disc space-y-0.5 pl-5">
                      {outcome.result.warnings.map((w, i) => (
                        <li key={i}>
                          <SafeText>{w}</SafeText>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
            {outcome.state === "refused" && (
              <div role="alert" className="rounded-md border border-critical/40 bg-critical-surface p-3 text-body" data-slot="restore-error">
                <p className="font-medium text-critical-foreground">Core refused the restore. Nothing was changed. · {formatTime(outcome.at)}</p>
                <p className="mt-0.5 break-words">
                  <SafeText>{exportRefusal(outcome.error, "restore")}</SafeText>
                </p>
                {issues.length > 0 && (
                  <ul className="mt-1 list-disc space-y-0.5 pl-5 text-small" aria-label="What the file fails">
                    {issues.map((i, n) => (
                      <li key={n}>
                        <span className="font-mono">
                          {i.entity} {escapeControl(i.id)}
                          {i.field ? `.${i.field}` : ""}
                        </span>
                        : <SafeText>{i.message}</SafeText>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
            {outcome.state === "not-sent" && (
              <div role="alert" className="rounded-md border border-critical/40 bg-critical-surface p-3 text-body" data-slot="restore-error">
                <p className="font-medium text-critical-foreground">The file did not reach core whole. Nothing was changed. · {formatTime(outcome.at)}</p>
                <p className="mt-0.5 break-words">
                  <SafeText>{exportRefusal(outcome.error, "restore")}</SafeText>
                </p>
                <p className="mt-0.5">The request ended before the last of the file had been sent, and core starts a restore only once it has the whole file. Check the connection to core, then restore again. Should core report a restore after all, this page says so here.</p>
              </div>
            )}
            {outcome.state === "unknown" &&
              (outcome.seen ? (
                <div role="alert" className="rounded-md border border-attention/50 bg-attention-surface p-3 text-body">
                  <p className="font-medium text-attention-foreground">Core reports that a restore ran</p>
                  <p className="mt-0.5">The answer to your restore was lost, and core has reported a restore since the file was sent. Unless someone else restored at the same moment, it was yours. What it warned about and which secrets lack a value did not reach this page: check Secrets and Overview.</p>
                </div>
              ) : (
                <div role="alert" className="rounded-md border border-attention/50 bg-attention-surface p-3 text-body" data-slot="restore-error">
                  <p className="font-medium text-attention-foreground">No answer from core: it is not known whether the restore ran · {formatTime(outcome.at)}</p>
                  <p className="mt-0.5 break-words">
                    <SafeText>{exportRefusal(outcome.error, "restore")}</SafeText>
                  </p>
                  <p className="mt-0.5">The whole file had been sent when the answer was lost, so the restore may have run or may still be running. This page has read everything again and says here when core reports a restore; do not restore again before checking what the pages show now.</p>
                </div>
              ))}
          </li>
        )}
      </ol>
      <AlertDialog open={confirming} onOpenChange={setConfirming}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Replace the current configuration with this file?</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-2 text-body text-foreground">
                <p>
                  The current configuration, alerts, history, query log and charts are replaced or deleted as listed on the page. This cannot be undone{exportedHere ? " except by restoring the export you just made" : ", and you chose to go on without a fresh export"}.
                </p>
                <p className="font-mono text-small break-all">{file ? escapeControl(file.name) : ""}</p>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction destructive onClick={() => file && restore.mutate(file)}>
              Restore configuration
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Panel>
  );
}

export function BackupTab({ draftDirty }: { draftDirty: boolean }) {
  return (
    <div className="space-y-4">
      <ExportPanel />
      <RestorePanel draftDirty={draftDirty} />
    </div>
  );
}
