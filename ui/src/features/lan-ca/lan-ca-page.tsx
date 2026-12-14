// LAN CA (core.md §11 `lanca.zones`, §12; security.md §2): the current root, which certificates
// come from it, what each listener with a LAN CA certificate serves as its edge reports it now
// (`lanca.listeners`, #160), a zones change (a new root: `rotation.ts`), and core's refusals in
// words. Core keeps no previous root, and what the listeners serve never holds a change up: the
// page shows it, and names the listeners that are behind before a change is confirmed.
// Everything a zones change needs afterwards is in this module and the shared
// patterns it imports, so it is loaded before the change: once core's web certificate comes from
// the new root, this browser may not be able to load another part of the UI.
import * as React from "react";
import { Link, useBlocker } from "@tanstack/react-router";
import { CircleCheckIcon, CircleHelpIcon, ClockAlertIcon, DownloadIcon, InfoIcon, RotateCwIcon, TriangleAlertIcon, type LucideIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Confirm } from "@/components/patterns/confirm";
import { useDraft, usePageDraftGuard } from "@/components/patterns/drafts";
import { Facts, PageHeader, Panel } from "@/components/patterns/page";
import { ErrorState, LoadingState, RefetchError } from "@/components/patterns/states";
import { StatusText, TONE_SURFACE, type Tone } from "@/components/patterns/status";
import { TagInput } from "@/components/patterns/tag-input";
import { Mono, SafeText } from "@/components/patterns/text";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { saveBlob } from "@/api/http";
import { useIdentity, RotationAnswerLost, useEntities, useRotateLanca, useSettings } from "@/api/queries";
import { lancaEventOf, useUiEvent } from "@/api/events";
import { errorMessage } from "@/api/errors";
import type { LancaEvent, LancaView, ListenerCertState, ListenerCertView, SettingsView } from "@/api/types";
import { formatTime } from "@/lib/format";
import { ALERT_KIND, LISTENER_CERT_STATE, label, term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { cn } from "@/lib/utils";
import { CopyValue, copyText } from "@/features/network/copy";
import {
  CLOCK_POLL_MS,
  browserEffect,
  clockPoll,
  listenersBehind,
  normalizeZones,
  derFingerprint,
  plainRootUrl,
  recoverySteps,
  replacedRoot,
  rootCertificate,
  rotationBlocked,
  rotationOutcome,
  rotationSteps,
  sameZones,
  servedSummary,
  uncoveredNames,
  webCertificate,
  zonesRefusal,
  type RotationOutcome,
  type Uncovered,
  type WayBack,
  type WebTls,
  type ZonesRefusal,
} from "./rotation";

/** The root as PEM on the downloads service. */
const ROOT_PEM = "/lanca/ca.pem";

const TONE_NOTICE_ICON: Partial<Record<Tone, LucideIcon>> = { ok: CircleCheckIcon, attention: TriangleAlertIcon, critical: TriangleAlertIcon, info: InfoIcon };

/**
 * Something the page says about the zones or a change to them. A result or a refusal arrives
 * after an action, so it is announced (`live`: politely, or at once for a refusal); what holds
 * from the start is plain text.
 */
function Notice({
  tone,
  icon,
  title,
  live,
  testId,
  children,
  ref,
}: {
  tone: Extract<Tone, "ok" | "attention" | "critical" | "info">;
  icon?: LucideIcon;
  title: React.ReactNode;
  live?: "polite" | "assertive";
  testId?: string;
  children?: React.ReactNode;
  ref?: React.Ref<HTMLDivElement>;
}) {
  const Icon = icon ?? TONE_NOTICE_ICON[tone] ?? InfoIcon;
  return (
    <div
      ref={ref}
      tabIndex={ref ? -1 : undefined}
      role={live === "assertive" ? "alert" : live === "polite" ? "status" : "note"}
      data-testid={testId}
      data-tone={tone}
      className={cn("flex gap-3 rounded-lg border p-3 text-body outline-none focus-visible:ring-2 focus-visible:ring-ring", TONE_SURFACE[tone])}
    >
      <Icon className="mt-0.5 size-4 shrink-0" aria-hidden />
      {/* A fingerprint is one long word: it wraps anywhere rather than widening the page. */}
      <div className="min-w-0 flex-1 space-y-1.5 text-foreground [overflow-wrap:anywhere]">
        <p className="font-semibold">{title}</p>
        {children}
      </div>
    </div>
  );
}

/** The ways back in after a zones change (`recoverySteps`), the plain-HTTP address as a link. */
function WaysBack({ steps, label }: { steps: WayBack[]; label: string }) {
  return (
    <ol className="list-decimal space-y-0.5 pl-5" aria-label={label}>
      {steps.map((w) => (
        <li key={w.text}>
          {w.text}
          {w.link && (
            <a href={w.link.href} className="underline underline-offset-2">
              {w.link.label}
            </a>
          )}
          {w.rest}
        </li>
      ))}
    </ol>
  );
}

/** LAN CA. */
export function LanCaPage() {
  const q = useSettings({ refetchInterval: clockPoll });
  const guard = usePageDraftGuard();
  /** The settings read again; throws when they can't be (the page keeps the view it had). */
  const { refetch } = q;
  const reload = React.useCallback(async () => {
    const r = await refetch();
    if (!r.isSuccess) throw r.error ?? new Error("The settings couldn't be read.");
    return r.data;
  }, [refetch]);
  return (
    <div className="space-y-4">
      <PageHeader
        title="LAN CA"
        description="Picket's own certificate authority for your network. It signs the certificates of the encrypted listeners (DoT, DoH) on the edges and, unless core has certificate files of its own, core's web certificate, for names under its zones only. A device trusts them once the root is installed on it."
      />
      {q.data === undefined ? (
        q.error ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : (
          <LoadingState rows={6} />
        )
      ) : (
        <>
          {q.error && <RefetchError error={q.error} onRetry={() => void q.refetch()} />}
          {guard.scope(<LanCa view={q.data} readAt={q.dataUpdatedAt} reload={reload} />)}
        </>
      )}
      {guard.dialog}
    </div>
  );
}

/**
 * The last `lanca` UI event since the page opened, naming the root a rotation replaced. Leaving
 * the page forgets it: its news ends with the visit.
 */
function useLastLancaEvent(): LancaEvent | undefined {
  const [last, setLast] = React.useState<LancaEvent>();
  useUiEvent((ev) => {
    const l = ev.type === "lanca" ? lancaEventOf(ev.data) : null;
    if (l) setLast(l);
  });
  return last;
}

function CurrentRoot({ ca, web }: { ca: LancaView; web: WebTls }) {
  const plain = plainRootUrl(web, ca.download);
  return (
    <Panel title="Current root" description="The certificate to install on devices as a trusted authority. Compare its fingerprint with the one the device shows when installing it.">
      <Facts
        items={[
          ["Fingerprint", <CopyValue value={ca.fingerprint} label="Copy the root's fingerprint" />],
          ["Zones", <SafeText mono>{ca.zones.join(", ")}</SafeText>],
          ["Made", ca.created_at ? formatTime(ca.created_at) : "Not known"],
          [
            "Download",
            <span className="flex flex-wrap gap-2">
              <Button asChild size="sm" variant="outline">
                <a href={web?.downloads ? web.downloads + ca.download : undefined} download>
                  <DownloadIcon /> DER (.crt)
                </a>
              </Button>
              <Button asChild size="sm" variant="outline">
                <a href={web?.downloads ? web.downloads + ROOT_PEM : undefined} download>
                  <DownloadIcon /> PEM
                </a>
              </Button>
            </span>,
          ],
          [
            "Without TLS",
            plain ? (
              <span>
                <Mono>{plain}</Mono>: for a device that doesn&apos;t trust the root yet (core&apos;s plain-HTTP port serves only the lists and this root).
              </span>
            ) : (
              <span className="text-muted-foreground">Not offered: core&apos;s plain-HTTP port (downloads.http_port) is not set.</span>
            ),
          ],
        ]}
      />
    </Panel>
  );
}

const CERT_TONE: Record<ListenerCertState, Tone> = { current: "ok", other_root: "attention", none: "attention", offline: "neutral" };
const CERT_ICON: Partial<Record<ListenerCertState, LucideIcon>> = { offline: CircleHelpIcon };

/** A listener's certificate state in words, with its icon (never colour alone). */
function CertState({ state }: { state: ListenerCertState }) {
  return (
    <StatusText tone={CERT_TONE[state]} icon={CERT_ICON[state]}>
      <span className="font-medium">{label(LISTENER_CERT_STATE, state)}</span>
    </StatusText>
  );
}

const listenerKey = (l: ListenerCertView) => `${l.edge_id}/${l.listener}`;

/** The columns of the listeners' table; `current` is the current root, to say when a listener's root is another one. */
const certColumns = (current: string): Column<ListenerCertView>[] => [
  {
    id: "listener",
    header: "Listener",
    priority: "primary",
    cell: (l) => (
      <span className="flex flex-col gap-0.5">
        <Link to="/listeners/$listenerId" params={{ listenerId: l.listener }} className="font-medium underline-offset-2 hover:underline">
          <SafeText mono>{l.listener}</SafeText>
        </Link>
        {/* One listener can be on several edges: the row is the listener on this edge, at every width. */}
        <span className="text-caption text-muted-foreground">
          on{" "}
          <Link to="/edges/$edgeId" params={{ edgeId: l.edge_id }} className="underline underline-offset-2">
            <SafeText>{l.edge_name || l.edge_id}</SafeText>
          </Link>
        </span>
      </span>
    ),
  },
  { id: "state", header: "Its certificate", priority: "status", cell: (l) => <CertState state={l.state} /> },
  {
    id: "root",
    header: "From root",
    priority: "detail",
    from: "lg",
    cell: (l) =>
      l.state === "current" ? (
        "The current root"
      ) : l.state === "other_root" ? (
        // The root its edge names: the one before a zones change, or one core never made.
        l.root && l.root !== current ? (
          <Mono className="[overflow-wrap:anywhere]">{escapeControl(l.root)}</Mono>
        ) : (
          "Not the current root; which one is not reported"
        )
      ) : l.state === "offline" ? (
        <span className="text-muted-foreground">Not known</span>
      ) : (
        <span className="text-muted-foreground">None</span>
      ),
  },
  { id: "next", header: "What happens next", priority: "detail", from: "md", className: "text-small", cell: (l) => term(LISTENER_CERT_STATE, l.state).help ?? "" },
];

/**
 * The edges' side: what each listener with a LAN CA certificate serves, as its edge reports it
 * now (`lanca.listeners`; core's `lanca_served` event says when to read it again). Apart from
 * what devices trust, which Picket cannot see.
 */
function EdgeCertificates({ ca }: { ca: LancaView }) {
  const summary = servedSummary(ca.listeners);
  return (
    <Panel
      title="Edge certificates"
      description="Each edge gets its listener certificates from core by itself and reports the root they come from. This is the edges' side only: whether a device trusts the root is not part of it."
    >
      <div className="panel-table-group space-y-3">
        <StatusText tone={summary.ok ? "ok" : "attention"}>{summary.text}</StatusText>
        {ca.listeners.length > 0 && (
          <CollectionTable
            label="Listener certificates, by edge"
            columns={certColumns(ca.fingerprint)}
            rows={ca.listeners}
            rowKey={listenerKey}
            rowLabel={(l) => `More about ${l.listener} on ${l.edge_name || l.edge_id}`}
          />
        )}
        <p className="text-small text-muted-foreground">
          Nothing here holds up a zones change. A listener of an online edge that stays off the current root is raised as the alert{" "}
          <Link to="/alerts" search={{ kind: "lanca_listener_other_root", state: "all" }} className="underline underline-offset-2">
            {ALERT_KIND.lanca_listener_other_root}
          </Link>{" "}
          after its delay; the usual cause is core&apos;s clock not being synchronised, so core signs no certificate. An offline edge is covered by its own alert.
        </p>
      </div>
    </Panel>
  );
}

/** The listeners that are behind, as the confirmation of a zones change lists them. */
function BehindList({ listeners }: { listeners: ListenerCertView[] }) {
  return (
    <div className="space-y-1" data-testid="lanca-behind">
      <p className="font-medium">Not on the current root now ({listeners.length}):</p>
      <ul className="list-disc space-y-0.5 pl-5" aria-label="Listeners not on the current root now">
        {listeners.map((l) => (
          <li key={listenerKey(l)}>
            <Mono>{escapeControl(l.listener)}</Mono> on <SafeText>{l.edge_name || l.edge_id}</SafeText>: {label(LISTENER_CERT_STATE, l.state).toLowerCase()}
          </li>
        ))}
      </ul>
      <p>This does not hold the change up. Each gets its certificate straight from the new root: an online edge within moments, an offline one when it reconnects.</p>
    </div>
  );
}

type ListenerRow = { id?: string; tls?: { managed?: string | null } | null };

/** The devices' side: who has to trust the root. Picket cannot see whether a device does. */
function DeviceTrust({ web, listeners }: { web: WebTls; listeners: ListenerRow[] | undefined }) {
  const managed = listeners?.filter((l) => l.tls?.managed);
  const cert = webCertificate(web);
  return (
    <Panel title="Device trust" description="Installing the root is done on each device, by hand or by device management. Picket can't see which devices trust the root: that is not known here.">
      <Facts
        items={[
          [
            "Listeners with a LAN CA certificate",
            managed === undefined ? (
              <span className="text-muted-foreground">Not known: the listeners could not be read.</span>
            ) : managed.length === 0 ? (
              "None: no device needs the root for DNS."
            ) : (
              <span>
                {managed.map((l, i) => (
                  <React.Fragment key={l.id}>
                    {i > 0 && ", "}
                    <Link to="/listeners/$listenerId" params={{ listenerId: l.id ?? "" }} className="underline underline-offset-2">
                      <SafeText>{l.tls?.managed}</SafeText>
                    </Link>
                  </React.Fragment>
                ))}
                . A device that uses one of them needs the root, or it refuses the listener&apos;s certificate.
              </span>
            ),
          ],
          [
            "Core's web certificate",
            cert === "managed"
              ? "From the LAN CA: a browser that opens Picket needs the root too, or it shows a certificate warning."
              : cert === "file"
                ? "From certificate files (web.tls is file): browsers don't need the root to open Picket."
                : "None: core serves its pages without TLS (web.tls is off).",
          ],
        ]}
      />
    </Panel>
  );
}

/**
 * What this page holds of a new root's certificate: the one certificate core's answer held, as a
 * PEM made from the bytes its fingerprint (`computed`) is of (`rootCertificate`).
 */
type Held = { state: "fetching" } | { state: "held"; pem: string; computed: string | null } | { state: "failed"; why: string };

/**
 * The certificate held, checked against the root core reported: `root` (its fingerprint is that
 * root's), `mismatch` (another), `unchecked` (this browser can't compute fingerprints here), or
 * not held yet.
 */
type Check = "fetching" | "failed" | "root" | "mismatch" | "unchecked";

function checkOf(held: Held, fingerprint: string): Check {
  if (held.state !== "held") return held.state;
  if (held.computed === null) return "unchecked";
  return held.computed === fingerprint ? "root" : "mismatch";
}

/** What the page says of the certificate held, by its check. */
const FINGERPRINT_NOTE: Record<Check, string> = {
  fetching: "",
  failed: "",
  root: "Its fingerprint is the one core reported.",
  mismatch: "",
  unchecked: "This browser can't compute its fingerprint here; compare it with the fingerprint above when you install it.",
};

/** What leaving asks first, by the check of the certificate held. */
const LEAVE_QUESTION: Record<Check, string> = {
  fetching: "It isn't held on this page yet: stay, and see the ways back in listed with the new root.",
  failed: "It isn't held on this page yet: stay, and see the ways back in listed with the new root.",
  root: "Copy it on this page, or save it and confirm the save there, first.",
  mismatch: "The certificate this page fetched isn't that root: stay, and fetch it again on this page.",
  unchecked: "This page can't check the certificate it holds against that root: compare its fingerprint when you install it.",
};

/** Whether this browser has the root yet, said under the certificate held. */
function keptNote(kept: boolean, check: Check): string {
  if (kept) return "You have the root: install it in this browser's (or the system's) trusted authorities, then reload this page.";
  if (check === "root") return "Leaving this page asks first until the root is copied, or saved and the save confirmed.";
  return "Leaving this page keeps asking: the certificate held isn't known to be the root core reported.";
}

/** What a Copy did, once it has finished. */
function copyNote(copied: { ok: boolean } | null): string {
  if (!copied) return "";
  if (copied.ok) return "Copied.";
  return "The browser did not allow copying: save the file instead.";
}

/** The rotation response may be the last trusted connection. Verify its PEM locally. */
function useFetchedRoot(pem: string, reload: () => Promise<SettingsView>): { held: Held; attempt: number; refetch: () => void } {
  const [initialPem] = React.useState(pem);
  const [held, setHeld] = React.useState<Held>({ state: "fetching" });
  const [attempt, setAttempt] = React.useState(0);
  React.useEffect(() => {
    const state = { live: true };
    void (async () => {
      try {
        const root = rootCertificate(attempt === 0 ? initialPem : (await reload()).lanca.pem);
        if ("why" in root) throw new Error(root.why);
        const computed = await derFingerprint(root.der);
        if (state.live) setHeld({ state: "held", pem: root.pem, computed });
      } catch (e) {
        if (state.live) setHeld({ state: "failed", why: e instanceof Error ? e.message : String(e) });
      }
    })();
    return () => {
      state.live = false;
    };
  }, [attempt, initialPem, reload]);
  const refetch = () => {
    setHeld({ state: "fetching" });
    setAttempt((n) => n + 1);
  };
  return { held, attempt, refetch };
}

/**
 * A root that replaced the one this page opened with: its certificate is held in the settings
 * response and kept in memory to save or copy, because with `web.tls`
 * managed core's web certificate already comes from this root and a new connection (a download
 * link, another part of the UI) may fail. Leaving asks first until the root is kept: copied (the
 * clipboard took it), or saved and the save confirmed here (a download can be cancelled, and the
 * page can't see it), each for the certificate held then. Only a certificate whose fingerprint is
 * the one core reported counts: one that differs (the root may have changed again) or can't be
 * checked here leaves the question in place, and a mismatch offers a new fetch, after which what
 * was saved or copied before counts for nothing ([`HeldRoot`] starts afresh with each fetch). What
 * Save and Copy give is the certificate checked, byte for byte; an answer with more than one
 * certificate is not taken.
 */
function NewRoot({ ca, web, from, mine, ref, reload }: { reload: () => Promise<SettingsView>; ca: LancaView; web: WebTls; /** The root it replaced, when known. */ from: string | null; /** This page's own change made it. */ mine: boolean; ref?: React.Ref<HTMLDivElement> }) {
  const root = useFetchedRoot(ca.pem, reload);
  const [kept, setKept] = React.useState(false);
  const affected = browserEffect(web).affected;
  const needed = affected && !kept;
  const blocker = useBlocker({ shouldBlockFn: () => needed, enableBeforeUnload: () => needed, withResolver: true });
  const recovery = recoverySteps(web, ca.download);
  const check = checkOf(root.held, ca.fingerprint);
  return (
    <>
      <Notice tone="attention" icon={RotateCwIcon} live="polite" testId={mine ? "lanca-rotated" : "lanca-replaced"} title={<>New root for {escapeControl(ca.zones.join(", "))}</>} ref={ref}>
        <p>
          {mine ? "Core made a new root" : "The LAN CA has a new root since this page opened"}: fingerprint <Mono>{escapeControl(ca.fingerprint)}</Mono>
          {from && (
            <>
              , replacing root <Mono>{escapeControl(from)}</Mono>
            </>
          )}
          . Save it and trust it on every device again:
        </p>
        <ul className="list-disc space-y-0.5 pl-5">
          {affected && <li>on this browser now: core&apos;s web certificate already comes from the new root, so this page fails on the browser&apos;s next connection to core.</li>}
          <li>on each device that uses the DoT or DoH listeners: each fails as soon as its edge re-issues its listener certificates, an online edge within moments, an offline one when it reconnects.</li>
        </ul>
        <div className="space-y-1.5 rounded-md border bg-background/60 p-3" data-testid="lanca-new-root">
          {root.held.state === "fetching" && <output className="block">Fetching the new root from core…</output>}
          {root.held.state === "held" && (
            <HeldRoot key={root.attempt} held={root.held} check={check} affected={affected} kept={kept} onKept={() => setKept(true)} onRefetch={root.refetch} />
          )}
          {root.held.state === "failed" && <FailedRoot web={web} why={root.held.why} onRefetch={root.refetch} />}
        </div>
        {recovery.length > 0 && (
          <>
            <p className="font-medium">If this browser can&apos;t open Picket any more:</p>
            <WaysBack steps={recovery} label="Ways back in after the change" />
          </>
        )}
        <p className="text-small">Core no longer trusts the old root. Edge certificates below shows each listener as its edge re-issues from the new one.</p>
      </Notice>
      <LeaveDialog open={blocker.status === "blocked"} onStay={() => blocker.reset?.()} onLeave={() => blocker.proceed?.()} question={LEAVE_QUESTION[check]} />
    </>
  );
}

/**
 * One fetch's certificate, to save or copy (mounted afresh with each fetch, so what was saved or
 * copied counts for this certificate only). A Copy's result is shown until the next Copy, and one
 * that finishes after a later Copy began, or after this certificate was let go, is dropped.
 * Copying a certificate checked to be the root keeps it; saving it does once the save is
 * confirmed, where this browser needs it (`affected`).
 */
function HeldRoot({
  held,
  check,
  affected,
  kept,
  onKept,
  onRefetch,
}: Readonly<{
  held: Extract<Held, { state: "held" }>;
  check: Check;
  affected: boolean;
  kept: boolean;
  onKept: () => void;
  onRefetch: () => void;
}>) {
  const [copied, setCopied] = React.useState<{ ok: boolean } | null>(null);
  const [saved, setSaved] = React.useState(false);
  /** The latest Copy, and whether this certificate is still the one held. */
  const copies = React.useRef(0);
  const live = React.useRef(true);
  React.useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
    };
  }, []);
  const isRoot = check === "root";
  const save = () => {
    saveBlob(new Blob([held.pem], { type: "application/x-pem-file" }), "picket-lan-ca.pem");
    setSaved(true);
  };
  const copy = () => {
    const mine = ++copies.current;
    setCopied(null);
    void copyText(held.pem).then((ok) => {
      if (!live.current || copies.current !== mine) return;
      setCopied({ ok });
      if (ok && isRoot) onKept();
    });
  };
  return (
    <>
      <p>
        This page holds the new root&apos;s certificate. {FINGERPRINT_NOTE[check]}
      </p>
      {check === "mismatch" && (
        <>
          <p role="alert" className="font-medium text-critical-foreground">
            The certificate fetched has fingerprint <Mono>{escapeControl(held.computed ?? "")}</Mono>, not the one above: the root may have changed again. Check the current root below before installing it.
          </p>
          <Button type="button" size="sm" variant="outline" onClick={onRefetch}>
            Fetch it again
          </Button>
        </>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" size="sm" onClick={save}>
          <DownloadIcon /> Save the new root (PEM)
        </Button>
        <Button type="button" size="sm" variant="outline" onClick={copy}>
          Copy the new root (PEM)
        </Button>
        <span role="status" className="text-small">
          {copyNote(copied)}
        </span>
      </div>
      {affected && !kept && isRoot && saved && (
        <div className="flex flex-wrap items-center gap-2" data-testid="lanca-confirm-save">
          <span className="text-small">The browser may have asked where to save picket-lan-ca.pem, and the download can be cancelled. Once the file is saved, say so:</span>
          <Button type="button" size="sm" variant="outline" onClick={onKept}>
            I saved the file
          </Button>
        </div>
      )}
      {affected && <p className="text-small">{keptNote(kept, check)}</p>}
    </>
  );
}

/** A fetch of the new root that failed, why, and the ways to try again. */
function FailedRoot({ why, onRefetch, web }: Readonly<{ web: WebTls; why: string; onRefetch: () => void }>) {
  return (
    <>
      <p role="alert" className="font-medium">
        The new root could not be fetched (<SafeText>{why}</SafeText>).
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" size="sm" variant="outline" onClick={onRefetch}>
          Fetch it again
        </Button>
        <Button asChild size="sm" variant="outline">
          <a href={web?.downloads ? web.downloads + ROOT_PEM : undefined} download>
            <DownloadIcon /> Try the download
          </a>
        </Button>
      </div>
    </>
  );
}

/** What leaving the page asks while this browser doesn't have the new root (`open`): stay, or leave anyway. */
function LeaveDialog({ open, onStay, onLeave, question }: Readonly<{ open: boolean; onStay: () => void; onLeave: () => void; question: string }>) {
  return (
    <AlertDialog open={open} onOpenChange={(o) => !o && onStay()}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Leave without the new root?</AlertDialogTitle>
          <AlertDialogDescription>
            Core&apos;s web certificate comes from the new root now, so this browser may not open Picket again until it trusts that root. {question}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Stay on this page</AlertDialogCancel>
          <AlertDialogAction destructive onClick={onLeave}>
            Leave anyway
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

/** The names in use the new zones leave out, each with where to rename it. */
function UncoveredNames({ names }: { names: Uncovered[] }) {
  return (
    <Notice tone="critical" live="polite" testId="lanca-uncovered" title="Names in use that these zones don't cover">
      <ul className="list-disc space-y-0.5 pl-5" aria-label="Names to move first">
        {names.map((n) => (
          <li key={`${n.use}:${n.listener ?? ""}:${n.name}`}>
            <Mono>{escapeControl(n.name)}</Mono>:{" "}
            {n.use === "listener" ? (
              <>
                the LAN CA name of listener{" "}
                <Link to="/listeners/$listenerId" params={{ listenerId: n.listener ?? "" }} className="underline underline-offset-2">
                  <SafeText>{n.listener}</SafeText>
                </Link>
              </>
            ) : (
              <>
                one of core&apos;s own names (
                <Link to="/settings" search={{ tab: "web" }} className="underline underline-offset-2">
                  Settings, Web and access
                </Link>
                ){n.here ? ". This page is open under it: core answers only to the names it has, so after renaming it open Picket by the new name or by core's IP address" : ""}
              </>
            )}
            .
          </li>
        ))}
      </ul>
      <p>Core refuses a zones change that leaves a name in use uncovered. Rename them first, or move in two steps: add the new zone next to the old one, rename, then remove the old zone. Each change is a new root.</p>
    </Notice>
  );
}

/** A rotation's result: core's new root and the root it replaced (`from`), or the root it kept. */
type Done = { kind: "rotated" | "kept"; fingerprint: string; zones: string[]; from: string };

/**
 * A rotation whose answer was lost (`RotationAnswerLost`) without a new root for its zones to
 * show for it: `why` as `rotationOutcome` says, judged at `at`. Unless the root went to other
 * zones (`elsewhere`), core may still commit it, so the page takes a later new root for these
 * zones as this rotation's, and settings read after `at` that still name `from` make an
 * `unreadable` one `unchanged`.
 */
type Unknown = { why: "unchanged" | "elsewhere" | "unreadable"; from: string; zones: string[]; message: string; at: number };

/**
 * The page's content. The zones are editable: a change is a new root (`rotationSteps`), confirmed
 * first and sent as `{lanca: {zones, rotate_from}}`, `rotate_from` the root the draft was edited
 * against (`base`): core rotates only from that root, so a draft begun before another change
 * can't replace a root nobody looked at (`409 lanca_root_changed`: Reload settings, then decide
 * again). A clean form follows a new root; a dirty one keeps its draft and says the root changed
 * (naming the root it replaced when this page got core's `lanca` event), offering Reload or Keep
 * my zones (then the next change is from the current root). No change is offered while core's
 * clock isn't synchronised (core refuses it: `503`), or a name in use would be left uncovered
 * (core's `422`, known here from `web.names` and the listeners). What the listeners serve is not
 * a reason (#160): the confirmation lists those not on the current root and goes on. The result
 * is judged by the root core has (`rotationOutcome`): its answer's, or after a lost answer the
 * settings read again, so a committed rotation shows as done even when its answer never came. A
 * root other than the one the page opened with is fetched and held (`NewRoot`), whoever made it.
 */
function LanCa({ view, readAt, reload }: { view: SettingsView; readAt: number; reload: () => Promise<SettingsView> }) {
  const ca = view.lanca;
  const services = useIdentity().data?.services;
  const web: WebTls = { ...view.settings.web, ...services };
  /** The root the page opened with: any other is new to this browser. */
  const [opened] = React.useState(ca.fingerprint);
  const [base, setBase] = React.useState({ fingerprint: ca.fingerprint, zones: ca.zones });
  const [draft, setDraft] = React.useState<string[]>(ca.zones);
  /** Core's refusal; `reloadFailed`: why Reload settings couldn't read them after it (it stands). */
  const [refusal, setRefusal] = React.useState<(ZonesRefusal & { reloadFailed?: string }) | null>(null);
  /** When core refused (ms): each refusal is a result of its own, announced and focused. */
  const [refusedAt, setRefusedAt] = React.useState(0);
  const [done, setDone] = React.useState<Done | null>(null);
  const [unknown, setUnknown] = React.useState<Unknown | null>(null);
  const [reloading, setReloading] = React.useState(false);
  const rotate = useRotateLanca();
  const listeners = useEntities("listeners");
  const last = useLastLancaEvent();
  const outcome = React.useRef<HTMLDivElement>(null);
  /** Shows a rotation's result; a new or kept root becomes the draft's base, its zones as core keeps them (its normal form). */
  const settle = (o: Done) => {
    setDone(o);
    setUnknown(null);
    setBase({ fingerprint: o.fingerprint, zones: o.zones });
    setDraft(o.zones);
  };
  if (unknown && unknown.why !== "elsewhere") {
    if (ca.fingerprint !== unknown.from) {
      // The root changed after a lost answer (core's `lanca` event, a refresh): this rotation if
      // the new root is for its zones, another change's if not.
      const o = rotationOutcome(unknown.from, unknown.zones, ca, false);
      if (o.kind === "rotated") settle({ ...o, from: unknown.from });
      else setUnknown({ ...unknown, why: "elsewhere" });
    } else if (unknown.why === "unreadable" && readAt > unknown.at) {
      // Read again since, still the root it changed from.
      setUnknown({ ...unknown, why: "unchanged" });
    }
  }
  // Not while this page's rotation is out: core sends its `lanca rotated` event before its answer,
  // so the new root can show first; the answer says whose it is.
  const moved = !rotate.isPending && ca.fingerprint !== base.fingerprint;
  if (moved && sameZones(draft, base.zones)) {
    // A clean form follows the root core has now (a change from another page, or this one's).
    setBase({ fingerprint: ca.fingerprint, zones: ca.zones });
    setDraft(ca.zones);
  }
  const zones = normalizeZones(draft);
  const changed = !sameZones(zones, ca.zones);
  useDraft(!sameZones(draft, base.zones));
  const blocked = rotationBlocked(ca);
  const effect = browserEffect(web);
  const plainUrl = plainRootUrl(web, ca.download);
  const plainLink = plainUrl && (
    <a href={plainUrl} className="underline underline-offset-2">
      plain-HTTP port {new URL(plainUrl).port || "80"}
    </a>
  );
  const rebase = (keepDraft: boolean, to: Pick<LancaView, "fingerprint" | "zones"> = ca) => {
    setBase({ fingerprint: to.fingerprint, zones: to.zones });
    if (!keepDraft) setDraft(to.zones);
    setRefusal(null);
    setUnknown(null);
  };
  /**
   * Core's `409 lanca_root_changed`: the settings read again, the draft on the root core has now,
   * to decide again. When they can't be read the refusal stays (the page may still have the
   * replaced root), saying so.
   */
  const reloadSettings = async () => {
    setReloading(true);
    try {
      rebase(false, (await reload()).lanca);
    } catch (e) {
      setRefusal((r) => r && { ...r, reloadFailed: errorMessage(e) });
    } finally {
      setReloading(false);
    }
  };
  const submit = () => {
    setRefusal(null);
    setDone(null);
    setUnknown(null);
    const from = base.fingerprint;
    const judge = (o: RotationOutcome, message: string) => {
      if (o.kind === "unknown") setUnknown({ why: o.why, from, zones, message, at: Date.now() });
      else settle({ ...o, from });
    };
    rotate.mutate(
      { zones, from },
      {
        onSuccess: (next) => judge(rotationOutcome(from, zones, next.lanca, true), ""),
        onError: (e) => {
          if (e instanceof RotationAnswerLost) judge(rotationOutcome(from, zones, e.now?.lanca ?? null, false), errorMessage(e.lost));
          else {
            setRefusal(zonesRefusal(e));
            setRefusedAt(Date.now());
          }
        },
      },
    );
  };
  // The result of a change is what the person waits for: it takes the focus when it arrives, so
  // it is read out and the keyboard continues from it (not from the button that made the change).
  const resultKey = done ? `${done.kind}:${done.fingerprint}` : unknown ? `unknown:${unknown.at}` : refusal ? `refusal:${refusedAt}` : "";
  // A moment later, since the confirmation, closing, hands the focus back to its button first.
  React.useEffect(() => {
    if (!resultKey) return;
    const t = window.setTimeout(() => outcome.current?.focus(), 100);
    return () => window.clearTimeout(t);
  }, [resultKey]);
  const steps = rotationSteps(web);
  const recovery = recoverySteps(web, ca.download);
  const replaced = replacedRoot(last, ca.fingerprint);
  // What the confirmation names: the listeners that are not on the current root as it is now.
  const behind = listenersBehind(ca.listeners);
  // Names in use the draft's zones leave out: core would refuse the change.
  const uncovered = changed && zones.length > 0 ? uncoveredNames(zones, web, listeners.data, window.location.hostname) : [];
  const mine = done?.kind === "rotated" && done.fingerprint === ca.fingerprint;
  const isNew = ca.fingerprint !== opened;
  const stale = refusal?.kind === "stale";
  const why = stale
    ? "Reload the settings first."
    : moved
      ? "Reload or keep your zones first."
      : blocked === "clock"
        ? "Waiting for core's clock to be synchronised."
        : uncovered.length > 0
          ? "Rename the names listed above first."
          : zones.length === 0
            ? "At least one zone is needed."
            : !changed
              ? "The zones are the ones core has."
              : null;
  return (
    <>
      {isNew && <NewRoot reload={reload} key={ca.fingerprint} ca={ca} web={web} from={mine ? done.from : replaced} mine={mine} ref={mine ? outcome : undefined} />}
      {done?.kind === "kept" && (
        <Notice tone="info" live="polite" testId="lanca-kept" title="The root stays" ref={outcome}>
          <p>
            Core has these zones already, as it writes them (<Mono>{escapeControl(done.zones.join(", "))}</Mono>), so root <Mono>{escapeControl(done.fingerprint)}</Mono> stays. Nothing changed.
          </p>
        </Notice>
      )}
      {unknown && (
        <Notice tone="attention" live="assertive" testId="lanca-unknown" title="Core's answer was lost" ref={outcome}>
          <p>
            <SafeText>{unknown.message}</SafeText>
          </p>
          {unknown.why === "unchanged" && (
            <p>
              Core still names root <Mono>{escapeControl(unknown.from)}</Mono>: it made no new root, or is still making it. This page shows the new root if core makes it; if nothing changes, try again.
            </p>
          )}
          {unknown.why === "elsewhere" && <p>The root is now one for other zones, from another change (below): check it, then decide again.</p>}
          {unknown.why === "unreadable" && (
            <p>
              Core&apos;s settings can&apos;t be read now either, so whether it made the new root isn&apos;t known.
              {effect.affected && (
                <>
                  {" "}
                  If it did, this browser can&apos;t reach core&apos;s pages until it trusts the new root (core&apos;s web certificate comes from it): accept the browser&apos;s certificate warning once, or{" "}
                  {plainLink ? <>download the root over the {plainLink}</> : <>copy <Mono>lanca/ca.crt</Mono> from core&apos;s data directory</>}, install it, then reload this page.
                </>
              )}
            </p>
          )}
        </Notice>
      )}
      <CurrentRoot ca={ca} web={web} />
      <EdgeCertificates ca={ca} />
      <DeviceTrust web={web} listeners={listeners.data} />
      <Panel title="Change the zones" description="The DNS names the LAN CA may sign: the LAN CA names of listeners and core's own names (web.names) must be under them. Changing the zones makes a new root.">
        <div className="space-y-4">
          {/* Core's own 409 for a replaced root says the same, with its action (below). */}
          {moved && !stale && (
            <Notice tone="attention" live="polite" testId="lanca-moved" title="The LAN CA root changed since you started editing">
              <p>
                It is now <Mono>{escapeControl(ca.fingerprint)}</Mono> for <Mono>{escapeControl(ca.zones.join(", "))}</Mono>
                {replaced && (
                  <>
                    , replacing root <Mono>{escapeControl(replaced)}</Mono>
                  </>
                )}
                . Reload the zones, or keep yours: a change then replaces the current root.
              </p>
              <span className="flex flex-wrap gap-2">
                <Button size="sm" variant="outline" onClick={() => rebase(false)}>
                  Reload
                </Button>
                <Button size="sm" variant="outline" onClick={() => rebase(true)}>
                  Keep my zones
                </Button>
              </span>
            </Notice>
          )}
          {refusal && (
            <Notice tone={refusal.kind === "clock" ? "attention" : "critical"} live="assertive" testId="lanca-refusal" title={refusal.title} ref={outcome}>
              <p>
                <SafeText>{refusal.message}</SafeText>
              </p>
              {refusal.kind === "orphans" && <p>Rename those names first, or move in two steps: add the new zone next to the old one, rename, then remove the old zone. Each change is a new root. Nothing was changed.</p>}
              {stale && (
                <>
                  <p>
                    Another change replaced the root you edited against
                    {moved && (
                      <>
                        {" "}
                        (now <Mono>{escapeControl(ca.fingerprint)}</Mono> for <Mono>{escapeControl(ca.zones.join(", "))}</Mono>)
                      </>
                    )}
                    . Nothing was changed: reload the settings and decide again.
                  </p>
                  {refusal.reloadFailed && (
                    <p className="font-medium text-critical-foreground">
                      Couldn&apos;t read the settings: <SafeText>{refusal.reloadFailed}</SafeText>. Try Reload settings again.
                    </p>
                  )}
                  <span className="flex flex-wrap gap-2">
                    <Button size="sm" variant="outline" onClick={() => void reloadSettings()} disabled={reloading}>
                      Reload settings
                    </Button>
                  </span>
                </>
              )}
              {refusal.kind === "clock" && <p>Nothing was changed. Try again once core&apos;s host has synchronised its clock (NTP).</p>}
            </Notice>
          )}
          {blocked === "clock" && (
            <Notice tone="attention" icon={ClockAlertIcon} testId="lanca-clock" title="Core's clock isn't synchronised yet">
              <p>
                A new root and the certificates it signs carry dates, and a root dated wrongly would leave every certificate invalid, so core makes no new root until its clock is synchronised. Check NTP on core&apos;s host; this page checks again every{" "}
                {CLOCK_POLL_MS / 1000} seconds and offers the change once it is.
              </p>
            </Notice>
          )}
          <div className="max-w-xl space-y-1.5">
            <Label htmlFor="lanca-zones">Zones</Label>
            <TagInput id="lanca-zones" value={draft} onChange={setDraft} disabled={rotate.isPending} placeholder="home.arpa" aria-describedby="lanca-zones-help" />
            <p id="lanca-zones-help" className="text-small text-muted-foreground">
              home.arpa, or zones under a domain you own: core refuses public suffixes.
            </p>
          </div>
          {uncovered.length > 0 && <UncoveredNames names={uncovered} />}
          <Notice tone="attention" title="Changing the zones makes a new CA root">
            <ul className="list-disc space-y-0.5 pl-5" aria-label="What a zones change does">
              {steps.map((t) => (
                <li key={t}>{t}</li>
              ))}
            </ul>
          </Notice>
          <Notice tone={effect.affected ? "attention" : "info"} testId="lanca-browser" title={effect.affected ? "If this browser loses this page" : "This browser is not affected"}>
            <p>{effect.text}</p>
            {recovery.length > 0 && (
              <>
                <p>When that happens, there are these ways back in:</p>
                <WaysBack steps={recovery} label="Ways back in" />
              </>
            )}
          </Notice>
          <div className="space-y-1.5">
            <div className="flex flex-wrap gap-2">
              <Confirm
                title="Make a new LAN CA root?"
                description={
                  <div className="max-h-[60dvh] space-y-2 overflow-y-auto text-left [overflow-wrap:anywhere]">
                    <p>
                      New zones: <Mono>{escapeControl(zones.join(", "))}</Mono> (now <Mono>{escapeControl(ca.zones.join(", "))}</Mono>), replacing root <Mono>{escapeControl(base.fingerprint)}</Mono>.
                    </p>
                    <ul className="list-disc space-y-0.5 pl-5">
                      {steps.map((t) => (
                        <li key={t}>{t}</li>
                      ))}
                    </ul>
                    {behind.length > 0 && <BehindList listeners={behind} />}
                    {recovery.length > 0 && (
                      <>
                        <p className="font-medium">If this browser can&apos;t open Picket afterwards:</p>
                        <WaysBack steps={recovery} label="Ways back in after the change" />
                      </>
                    )}
                    {!effect.affected && <p>{effect.text}</p>}
                  </div>
                }
                confirmLabel="Make a new root"
                destructive
                onConfirm={submit}
              >
                <Button disabled={why !== null || rotate.isPending} title={stale || moved ? (why ?? undefined) : undefined} aria-describedby={why && changed && !rotate.isPending ? "lanca-change-why" : undefined}>
                  <RotateCwIcon /> Change zones…
                </Button>
              </Confirm>
              {changed && (
                // The zones core has now, on the root core has now: after another change replaced
                // the root, the draft's base follows too, so nothing is left unsaved.
                <Button
                  variant="outline"
                  onClick={() => {
                    setBase({ fingerprint: ca.fingerprint, zones: ca.zones });
                    setDraft(ca.zones);
                  }}
                  disabled={rotate.isPending}
                >
                  Undo
                </Button>
              )}
            </div>
            {rotate.isPending ? (
              <p role="status" className="text-small text-muted-foreground">
                Core is making the new root…
              </p>
            ) : (
              why &&
              changed && (
                <p id="lanca-change-why" className="text-small text-muted-foreground">
                  {why}
                </p>
              )
            )}
          </div>
        </div>
      </Panel>
    </>
  );
}
