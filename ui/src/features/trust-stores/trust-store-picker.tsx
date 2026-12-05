// Choosing the trust store an upstream, a provider or an HTTPS proxy checks certificates against
// (#11, decision record 0220). As the proxy and upstream group pickers: a searchable dialog with
// the default ("Public certificate authorities (Mozilla's list)") first, the saved stores, and a
// new store made at the point of use, which is then the one chosen.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { CheckIcon, ChevronsUpDownIcon, PlusIcon } from "lucide-react";
import { useEntities } from "@/api/queries";
import type { TrustStoreDef } from "@/api/types";
import { useDiscardGuard } from "@/components/patterns/drafts";
import type { ControlProps } from "@/components/patterns/field";
import { ErrorState } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { formatTime } from "@/lib/format";
import { useIfMounted } from "@/lib/if-mounted";
import { PUBLIC_ROOTS, certificateCount, earliest, expiryOf } from "./certificates";
import { TrustStoreForm } from "./trust-store-form";

/** What a store is, in a few words: its certificates and the first expiry. */
function storeWords(t: TrustStoreDef): string {
  const n = t.certificates?.length ?? 0;
  const first = earliest(t);
  return first ? `${certificateCount(n)}, first expiry ${formatTime(first.not_after)}` : certificateCount(n);
}

/** The trigger's words: the chosen store, or the public certificate authorities. */
function chosenWords(value: string | null | undefined, chosen: TrustStoreDef | undefined, reading: boolean): string {
  if (!value) return PUBLIC_ROOTS;
  if (chosen) return `${chosen.name || chosen.id} · ${storeWords(chosen)}`;
  return reading ? value : `${value} (not found)`;
}

/** A new trust store made where it is needed; saving it chooses it. */
function NewStoreDialog({ onClose, onSaved }: { onClose: () => void; onSaved: (store: TrustStoreDef) => void }) {
  // Dismissing asks before it drops a draft; a save that completes after it chooses nothing.
  const discard = useDiscardGuard(onClose);
  const ifOpen = useIfMounted();
  return (
    <Dialog open onOpenChange={(open) => !open && discard.requestClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>New trust store</DialogTitle>
          <DialogDescription>Saving it chooses it here. Other upstreams and providers can use it too.</DialogDescription>
        </DialogHeader>
        {/* Its own form: a submit here never reaches the page's form behind the dialog. */}
        <div onSubmit={(e) => e.stopPropagation()}>
          <TrustStoreForm onSaved={ifOpen(onSaved)} onCancel={discard.requestClose} onDirty={discard.onDirty} />
        </div>
        {discard.dialog}
      </DialogContent>
    </Dialog>
  );
}

/**
 * The trust store picker: a button with the chosen store that opens the dialog. `purpose` says,
 * in the dialog, what the store vouches for here. Spread a `Field`'s control props on it, so the
 * label, help and error belong to the button.
 */
export function TrustStorePicker({
  value,
  onChange,
  purpose,
  ...control
}: Readonly<ControlProps & { value?: string | null; onChange: (id: string | null) => void; purpose: React.ReactNode }>) {
  const stores = useEntities("trust-stores");
  const [mode, setMode] = React.useState<"pick" | "create" | null>(null);
  const [query, setQuery] = React.useState("");
  const chosen = stores.data?.find((t) => t.id === value);
  const choose = (next: string | null) => {
    onChange(next);
    setMode(null);
  };
  const term = query.trim().toLowerCase();
  const showPublic = PUBLIC_ROOTS.toLowerCase().includes(term);
  const matches = (stores.data ?? []).filter((t) => [t.id, t.name, ...(t.certificates ?? []).map((c) => c.subject)].some((s) => s.toLowerCase().includes(term)));
  const first = chosen ? earliest(chosen) : null;
  const state = first ? expiryOf(first.not_after) : "valid";
  return (
    <div className="space-y-1">
      <Button
        {...control}
        type="button"
        variant="outline"
        className="h-auto min-h-9 w-full justify-between whitespace-normal text-left sm:w-[28rem]"
        onClick={() => {
          setQuery("");
          setMode("pick");
        }}
      >
        <SafeText>{chosenWords(value, chosen, stores.data === undefined)}</SafeText>
        <ChevronsUpDownIcon />
      </Button>
      {value && stores.data && !chosen && <p className="text-small text-critical-foreground">No trust store has the id {value}: choose another one.</p>}
      {state === "expired" && <StatusText tone="critical">A certificate in this store has expired.</StatusText>}
      {state === "soon" && <StatusText tone="attention">A certificate in this store expires within 30 days.</StatusText>}
      {chosen && (
        <p className="text-small">
          <Link to="/trust-stores/$storeId" params={{ storeId: chosen.id }} className="underline underline-offset-2">
            Open the trust store {chosen.name || chosen.id}
          </Link>
        </p>
      )}
      {mode === "pick" && (
        <Dialog open onOpenChange={(open) => !open && setMode(null)}>
          <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>Choose a trust store</DialogTitle>
              <DialogDescription>{purpose}</DialogDescription>
            </DialogHeader>
            <Input autoFocus aria-label="Search trust stores" placeholder="Search by name, id or certificate" value={query} onChange={(e) => setQuery(e.target.value)} />
            <ul aria-label="Trust stores" className="max-h-72 space-y-1 overflow-y-auto">
              {showPublic && (
                <li>
                  <Button type="button" variant="ghost" className="h-auto w-full justify-between gap-3 py-2 text-left whitespace-normal" onClick={() => choose(null)}>
                    <span className="min-w-0">
                      <span className="block font-medium">{PUBLIC_ROOTS}</span>
                      <span className="block text-small text-muted-foreground">The default: the authorities browsers trust.</span>
                    </span>
                    {!value && <CheckIcon aria-label="chosen" />}
                  </Button>
                </li>
              )}
              {matches.map((t) => (
                <li key={t.id}>
                  <Button type="button" variant="ghost" className="h-auto w-full justify-between gap-3 py-2 text-left whitespace-normal" onClick={() => choose(t.id)}>
                    <span className="min-w-0">
                      <span className="block font-medium">
                        <SafeText>{t.name || t.id}</SafeText>
                      </span>
                      <span className="block text-small text-muted-foreground">{storeWords(t)}</span>
                    </span>
                    {value === t.id && <CheckIcon aria-label="chosen" />}
                  </Button>
                </li>
              ))}
            </ul>
            {stores.isPending && <output className="text-small text-muted-foreground">Reading the trust stores…</output>}
            {stores.error && <ErrorState error={stores.error} onRetry={() => void stores.refetch()} />}
            {stores.data && term && !showPublic && matches.length === 0 && <p className="text-small text-muted-foreground">No trust store matches.</p>}
            <Button type="button" variant="outline" onClick={() => setMode("create")}>
              <PlusIcon /> New trust store
            </Button>
          </DialogContent>
        </Dialog>
      )}
      {mode === "create" && <NewStoreDialog onClose={() => setMode("pick")} onSaved={(t) => choose(t.id)} />}
    </div>
  );
}
