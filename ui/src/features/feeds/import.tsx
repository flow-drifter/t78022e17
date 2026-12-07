// Importing a file into a feed (feeds.md §4): the file picker that never puts a chosen file into
// a text box, what a file declares about itself, core's refusal with its problems, and the
// dialog that imports into a feed that exists. Importing into a new feed is a page (new-feed.tsx).
import * as React from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { TriangleAlertIcon } from "lucide-react";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { ApiError, errorMessage, hasIssues } from "@/api/errors";
import { getDatasetGeneration, isReplaced, useUiEvent } from "@/api/events";
import { request } from "@/api/http";
import { downloadCap, invalidateConfig, qk } from "@/api/queries";
import type { FeedDef, FeedFile, Imported } from "@/api/types";
import { formatBytes, formatCompact } from "@/lib/format";
import { EMPTY_SOURCE, HEAD_BYTES, KIND_LABEL, declaresSettings, hasSource, importBody, importSizeProblem, inspectFile, inspectImport, type DeclaredSettings, type ImportSourceValue } from "@/lib/import-file";
import { CATEGORY, FEED_FORMAT, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { declaredDomainsAs, displayedBaseVersion, importBaseVersion, importIntoQuery, importMismatch } from "./data";
import { getDisplayedBase, getRecoveryBase, hasAnyPinnedRecovery, notifyFeedRepaired, pageWrite, recordSave, subscribeDisplayedBase, type Line } from "./manual-line";

/** The settings an export declares, as the form shows them (feeds.md §4). */
export function DeclaredView({ d }: { d: DeclaredSettings }) {
  const json = (v: unknown) => (v === undefined ? "Not stated" : escapeControl(JSON.stringify(v)));
  const rows: [string, React.ReactNode][] = [
    ["Feed id", d.id ? <Mono>{escapeControl(d.id)}</Mono> : "Not stated"],
    ["Name", d.name ? <SafeText>{d.name}</SafeText> : "Not stated"],
    ["Format", d.format ? label(FEED_FORMAT, d.format) : "Not stated"],
    ["Format options", <Mono>{json(d.format_options)}</Mono>],
    ["Category", d.category ? label(CATEGORY, d.category) : "Not stated"],
    ["Checked against", <Mono>{json(d.safety_check_against)}</Mono>],
    ["Rules kept beyond blocks", <Mono>{json(d.rule_policy)}</Mono>],
  ];
  if (d.misp_type) rows.push(["MISP type", <Mono>{escapeControl(d.misp_type)}</Mono>]);
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 rounded-md border p-2 text-small" aria-label="What the file declares">
      {rows.map(([k, v]) => (
        <React.Fragment key={k}>
          <dt className="text-muted-foreground">{k}</dt>
          <dd className="min-w-0 break-all">{v}</dd>
        </React.Fragment>
      ))}
    </dl>
  );
}

/**
 * A file picker or pasted text. A chosen file is never put into the text box: its head is read
 * once to tell what it is, and its body built once when sent (lib/import-file.ts).
 */
export function ImportSource({
  value,
  onChange,
  accept = ".json,.txt,.list,text/plain,application/json",
  pastePlaceholder = "A JSON export, a file export or a plain list",
  showKind = true,
}: {
  value: ImportSourceValue;
  onChange: (v: ImportSourceValue) => void;
  accept?: string;
  pastePlaceholder?: string;
  /** Say what kind of feed import it is. */
  showKind?: boolean;
}) {
  const [reading, setReading] = React.useState(false);
  /** Bumped by each choice: an inspection applies only while its file is still the one chosen. */
  const choice = React.useRef(0);
  const info = value.info;
  return (
    <div className="space-y-2">
      <div className="space-y-1.5">
        <Label htmlFor="imp-file">File</Label>
        <Input
          id="imp-file"
          className="max-w-md"
          type="file"
          accept={accept}
          onChange={(e) => {
            const n = ++choice.current;
            const f = e.target.files?.[0];
            if (!f) {
              setReading(false);
              onChange(EMPTY_SOURCE);
              return;
            }
            // Not sendable until inspected (hasSource), so an earlier file cannot be sent meanwhile.
            onChange({ file: f, text: "", info: null });
            setReading(true);
            void (async () => {
              try {
                const inspected = await inspectFile(f);
                if (n === choice.current) onChange({ file: f, text: "", info: inspected });
              } finally {
                if (n === choice.current) setReading(false);
              }
            })();
          }}
        />
      </div>
      {!value.file && (
        <div className="space-y-1.5">
          <Label htmlFor="imp-text">…or paste</Label>
          <Textarea
            id="imp-text"
            value={value.text}
            onChange={(e) => {
              const text = e.target.value;
              onChange({ file: null, text, info: text ? inspectImport(text.slice(0, HEAD_BYTES), text.length <= HEAD_BYTES) : null });
            }}
            rows={6}
            className="max-w-3xl font-mono text-small"
            placeholder={pastePlaceholder}
          />
        </div>
      )}
      <p className="text-small text-muted-foreground" role="status">
        {reading ? "Reading the file…" : null}
        {!reading && info && hasSource(value) ? (
          <>
            {value.file ? `${escapeControl(value.file.name)}: ` : ""}
            {showKind ? `${KIND_LABEL[info.kind]}, ` : ""}
            {value.file ? formatBytes(value.file.size) : `${formatCompact(value.text.length)} characters`}.
          </>
        ) : null}
      </p>
    </div>
  );
}

const FIELD_LABEL: Record<string, string> = {
  format: "Format",
  format_options: "Format options",
  category: "Category",
  safety_check_against: "Checked against",
  rule_policy: "Rules kept beyond blocks",
  id: "Id",
  name: "Name",
};

/**
 * Core's refusal of an import that names its problems (`422`, code `validation`): each issue with
 * its field, e.g. a setting picked here that the file declares otherwise, or one that is not the
 * feed's (feeds.md §4).
 */
export function ImportIssues({ error }: { error: unknown }) {
  if (!hasIssues(error)) return null;
  return (
    <div role="alert" className="space-y-1 rounded-md border border-critical/40 bg-critical-surface p-3 text-body">
      <p className="flex items-center gap-2 font-medium text-critical-foreground">
        <TriangleAlertIcon className="size-4 shrink-0" aria-hidden /> Core refused the import
      </p>
      <ul className="list-disc space-y-0.5 pl-5" aria-label="Import issues">
        {error.issues.map((i, n) => (
          <li key={n}>
            {i.field && !i.message.startsWith(`${i.field}:`) ? <span className="font-medium">{FIELD_LABEL[i.field] ?? escapeControl(i.field)}: </span> : null}
            <SafeText>{i.message}</SafeText>
          </li>
        ))}
      </ul>
      <p>Nothing changed. A file that declares its settings keeps them; change the feed afterwards on its Settings tab.</p>
    </div>
  );
}

export const DISABLED_NOTICE = "The feed is off, so the file is not read into entries until it is turned on.";

function importDoneMessage(manual: boolean, repaired: boolean, changed: boolean, enabled: boolean | undefined): string {
  if (!manual) return "Import run queued.";
  if (repaired) return "Restored the stored file.";
  if (!changed) return "Nothing changed: the file already holds this.";
  return enabled ? "Imported: the update's result follows." : "Imported. No update follows while the feed is off.";
}

function refreshUnmountedManualFile(
  qc: ReturnType<typeof useQueryClient>,
  id: string,
  hadRecovery: boolean,
  hadError: boolean,
  changed: boolean,
): void {
  if (hadRecovery) {
    void qc.resetQueries({ queryKey: qk.manualFile(id), exact: true });
    return;
  }
  if (changed) {
    void qc.invalidateQueries({ queryKey: qk.manualFile(id), refetchType: hadError ? "active" : "none" });
    return;
  }
  if (hadError) {
    void qc.invalidateQueries({ queryKey: qk.manualFile(id), refetchType: "active" });
  }
}

function reconcileManualImport(qc: ReturnType<typeof useQueryClient>, id: string, line: Line, r: Imported): { result: Imported; repaired: boolean } {
  const state = qc.getQueryState<FeedFile | null>(qk.manualFile(id));
  const hadRecovery = getRecoveryBase(line) !== null || hasAnyPinnedRecovery(id) || (state?.data == null && !!state?.error);
  const hadError = hadRecovery || !!state?.error;
  qc.removeQueries({ queryKey: qk.manualFileRecovery(id) });
  if (r.version) {
    const { handledByMounted } = notifyFeedRepaired(id, line, { version: r.version, savedAt: r.saved_at ?? null, changed: r.changed });
    if (r.changed) recordSave(line, { version: r.version, at: r.saved_at ?? null, content: null });
    if (!handledByMounted) refreshUnmountedManualFile(qc, id, hadRecovery, hadError, r.changed);
  }
  return { result: r, repaired: hadError && !r.changed };
}

const INSTANCE_REPLACED_IMPORT_ERROR =
  "An instance recovery replaced the file while preparing this import. Check the current file before importing again.";

function assertImportNotReplaced(
  manual: boolean,
  useFresh: boolean,
  replaced: boolean,
  boundBeforeReplace: boolean,
): void {
  if (manual && replaced && (useFresh || !boundBeforeReplace)) {
    throw new Error(INSTANCE_REPLACED_IMPORT_ERROR);
  }
}

/** Imports a file into a feed that exists: replace or merge for a manual list, merge only for a provider's feed. */
export function ImportIntoDialog({ feed, line, onClose, onDone }: { feed: FeedDef; line: Line; onClose: () => void; onDone: (said: string) => void }) {
  const qc = useQueryClient();
  const manual = !feed.provider;
  const id = feed.id ?? "";
  const [src, setSrc] = React.useState<ImportSourceValue>(EMPTY_SOURCE);
  const [mode, setMode] = React.useState<"replace" | "merge">(manual ? "replace" : "merge");
  const [failed, setFailed] = React.useState<string | null>(null);
  const preparation = React.useRef<AbortController | null>(null);
  React.useLayoutEffect(() => {
    const controller = new AbortController();
    preparation.current = controller;
    return () => controller.abort();
  }, []);
  const close = () => {
    preparation.current?.abort();
    onClose();
  };
  const [retryFresh, setRetryFresh] = React.useState(false);
  const freshRetryAllowed = React.useRef(false);
  const replaceCount = React.useRef(0);
  const selectionSeq = React.useRef(0);
  const lastAttempt = React.useRef({ replace: 0, era: line.era, seq: 0 });
  // Keep the first base shown to this dialog and the instance era when it was bound, so a base
  // first bound after an instance replacement during preparation is rejected while a pre-existing
  // base stays pinned. An explicit retry after a 409 can read the current version.
  const initialBound = manual ? displayedBaseVersion(qc, id, line) : null;
  const boundBase = React.useRef(initialBound);
  const boundEra = React.useRef<number | null>(initialBound ? line.era : null);
  const boundReplace = React.useRef<number | null>(initialBound ? 0 : null);
  React.useLayoutEffect(() => {
    if (!manual || boundBase.current) return;
    const bindDisplayed = () => {
      if (boundBase.current) return;
      const next = getDisplayedBase(line);
      if (!next) return;
      boundBase.current = next;
      boundEra.current = line.era;
      boundReplace.current = replaceCount.current;
    };
    const unsubscribe = subscribeDisplayedBase(line, bindDisplayed);
    bindDisplayed();
    return unsubscribe;
  }, [manual, line]);
  const kind = src.info?.kind ?? "list";
  useUiEvent((ev) => {
    if (isReplaced(ev)) {
      replaceCount.current++;
      freshRetryAllowed.current = false;
      setRetryFresh(false);
    }
  });
  const m = useMutation({
    mutationFn: async (attemptSeq: number) => {
      setFailed(null);
      // A file core could not take is refused before it is read (api.md §7).
      const signal = preparation.current?.signal;
      if (!signal) throw new DOMException("Import cancelled", "AbortError");
      const startReplace = replaceCount.current;
      const startEra = line.era;
      lastAttempt.current = { replace: startReplace, era: startEra, seq: attemptSeq };
      const useFresh = retryFresh && freshRetryAllowed.current;
      const cap = await downloadCap(qc);
      signal.throwIfAborted();
      const tooLarge = await importSizeProblem(src, cap);
      signal.throwIfAborted();
      if (tooLarge) throw new Error(tooLarge);
      const checkReplacement = () => {
        const replaced = replaceCount.current !== startReplace || line.era !== startEra;
        const boundBeforeReplace =
          boundBase.current !== null &&
          boundEra.current === startEra &&
          boundReplace.current === startReplace;
        assertImportNotReplaced(manual, useFresh, replaced, boundBeforeReplace);
      };
      let postDatasetGen = getDatasetGeneration();
      const post = async (observed?: string | null) => {
        signal.throwIfAborted();
        const { body, kind: sent } = await importBody(src, signal);
        signal.throwIfAborted();
        checkReplacement();
        // The first displayed version can arrive while status or the upload body is being read.
        const base = manual && !useFresh && boundBase.current ? boundBase.current.version : observed;
        // Record the instance era and dataset generation when the POST is actually dispatched so
        // a pinned import that validly proceeds after pre-dispatch recovery keeps its reply, while
        // any recovery landing after dispatch suppresses stale reconciliation and fresh-retry 409s.
        lastAttempt.current = { replace: replaceCount.current, era: line.era, seq: attemptSeq };
        postDatasetGen = getDatasetGeneration();
        return request<Imported>("POST", `/feeds/${encodeURIComponent(id)}/import`, { query: { mode, base_version: base ?? undefined, ...importIntoQuery(sent, feed) }, body });
      };
      if (!manual) {
        const result = await post();
        return { result, repaired: false, staleDataset: getDatasetGeneration() !== postDatasetGen };
      }
      // A save of the page (manual-line.ts): as it lands, the line takes it and an open editor
      // reloads (or warns while it holds edits) and shows its update; one opened later reads the
      // file again.
      return pageWrite(
        line,
        async () => {
          const observed = await importBaseVersion(qc, id, line, useFresh, boundBase.current, signal);
          signal.throwIfAborted();
          checkReplacement();
          return post(observed);
        },
        (r) => {
          if (getDatasetGeneration() !== postDatasetGen) {
            void qc.invalidateQueries({ queryKey: qk.manualFile(id), exact: true, refetchType: "active" });
            return { result: r, repaired: false, staleDataset: true };
          }
          return { ...reconcileManualImport(qc, id, line, r), staleDataset: false };
        },
      );
    },
    onSuccess: ({ result: r, repaired, staleDataset }) => {
      invalidateConfig(qc, "feeds");
      void qc.invalidateQueries({ queryKey: ["feeds", id] });
      if (staleDataset || preparation.current?.signal.aborted) return;
      // A feed that is off gets no update (feeds.md §1): its saves are read once it is on.
      onDone(importDoneMessage(manual, repaired, r.changed, feed.enabled));
      close();
    },
    onError: (e, attemptSeq) => {
      if (preparation.current?.signal.aborted || attemptSeq !== selectionSeq.current) return;
      if (manual && e instanceof ApiError && e.status === 409) {
        // A stale base_version (api.md §7): enable fresh retry only when the 409 came from an
        // attempt started in the current instance era for the current source selection.
        const replacedDuringAttempt =
          lastAttempt.current.seq !== attemptSeq ||
          replaceCount.current !== lastAttempt.current.replace ||
          line.era !== lastAttempt.current.era;
        if (!replacedDuringAttempt) {
          freshRetryAllowed.current = true;
          setRetryFresh(true);
        }
        if (getDisplayedBase(line) === null) {
          void qc.invalidateQueries({ queryKey: qk.manualFile(id), refetchType: "none" });
        }
        setFailed("The file changed since this page read it (a save, an import or an append elsewhere). Import again to use the current file.");
        return;
      }
      // Core's issues (a setting that is not the feed's) are listed below.
      if (!hasIssues(e)) setFailed(errorMessage(e));
    },
  });
  const pinned = hasSource(src) ? importIntoQuery(kind, feed) : {};
  // An export says the format its entries were read in (that of the update behind them, which
  // is not the feed's own between a format edit and its re-read): the dialog shows that one, and
  // compares it with the feed's as core does, before anything is sent.
  const declared = hasSource(src) && declaresSettings(kind) && src.info?.declared?.format ? src.info.declared : null;
  const declaredAs = declaredDomainsAs(declared);
  const mismatch = importMismatch(declared, feed);
  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent wide>
        <DialogHeader>
          <DialogTitle>Import into {escapeControl(feed.name || id)}</DialogTitle>
          <DialogDescription>
            {manual
              ? "Replace the file with an export or a plain list, or merge into it: imported lines keep their first-seen dates, duplicates collapse and the earlier date wins."
              : "Merge an export into this provider feed, e.g. to seed a feed that keeps adding: entries of types it keeps adding to are inserted with their dates; other types are skipped. Replacing a provider feed is refused, since its next download would undo it."}{" "}
            An export goes in only when its entries were read as this feed reads its file: the same format and, for a plain list, names matching the same way.
          </DialogDescription>
        </DialogHeader>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            if (mismatch === null) m.mutate(selectionSeq.current);
          }}
        >
          {manual && (
            <div className="flex flex-wrap gap-4 text-body" role="radiogroup" aria-label="Import mode">
              {(["replace", "merge"] as const).map((x) => (
                <label key={x} className="flex items-center gap-2">
                  <input type="radio" name="mode" checked={mode === x} onChange={() => setMode(x)} /> {x === "replace" ? "Replace the file" : "Merge into the file"}
                </label>
              ))}
            </div>
          )}
          <ImportSource
            value={src}
            onChange={(v) => {
              selectionSeq.current++;
              setSrc(v);
              if (manual && hasSource(v) && !boundBase.current) {
                const next = displayedBaseVersion(qc, id, line);
                if (next) {
                  boundBase.current = next;
                  boundEra.current = line.era;
                  boundReplace.current = replaceCount.current;
                }
              }
              freshRetryAllowed.current = false;
              setRetryFresh(false);
              setFailed(null);
              m.reset();
            }}
          />
          {pinned.format && (
            <p className="text-small text-muted-foreground">
              Read as <Mono>{pinned.format}</Mono>
              {pinned.domains_as ? (
                <>
                  {" "}
                  with names matching <Mono>{pinned.domains_as}</Mono>
                </>
              ) : null}
              {kind === "misp-list" ? ": a MISP warninglist goes only into a misp-warninglist feed." : ", the feed's format."}
            </p>
          )}
          {declared && (
            <p className="text-small text-muted-foreground" data-slot="import-declared">
              The export's entries were read as <Mono>{escapeControl(declared.format ?? "")}</Mono>
              {declaredAs ? (
                <>
                  {" "}
                  with names matching <Mono>{escapeControl(declaredAs)}</Mono>
                </>
              ) : null}
              {mismatch ? "." : ", as this feed reads its file."}
            </p>
          )}
          {mismatch && (
            <p role="alert" data-slot="import-mismatch" className="rounded-md border border-attention/50 bg-attention-surface p-2 text-body">
              <SafeText>{mismatch}</SafeText> Core refuses this import, so it is not sent. The export can go into a feed that reads the same way, or become a new manual feed (Feeds → Import…).
            </p>
          )}
          <ImportIssues error={m.error} />
          {failed && (
            <p role="alert" className="rounded-md border border-critical/40 bg-critical-surface p-2 text-body text-critical-foreground">
              Not imported: <SafeText>{failed}</SafeText>
            </p>
          )}
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={close}>
              Cancel
            </Button>
            <Button type="submit" disabled={!hasSource(src) || m.isPending || mismatch !== null}>
              {m.isPending ? "Importing…" : "Import"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
