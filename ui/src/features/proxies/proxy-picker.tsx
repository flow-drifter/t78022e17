import * as React from "react";
import { CheckIcon, ChevronsUpDownIcon, PlusIcon } from "lucide-react";
import { useEntities } from "@/api/queries";
import type { ControlProps } from "@/components/patterns/field";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { ErrorState } from "@/components/patterns/states";
import { proxyEndpoint } from "./proxy-endpoint";
import { ProxyEditor } from "./proxy-editor";

export function ProxyPicker({
  value,
  onChange,
  purpose = "Use a saved proxy for this provider’s downloads and SQS requests, or connect directly.",
  directLabel = "Direct connection (no proxy)",
  ...control
}: Readonly<ControlProps & { value?: string | null; onChange: (id: string | null) => void; purpose?: string; directLabel?: string }>) {
  const proxies = useEntities("proxies");
  const [mode, setMode] = React.useState<"pick" | "create" | null>(null);
  const [query, setQuery] = React.useState("");
  const selected = proxies.data?.find((p) => p.id === value);
  const choose = (next: string | null) => { onChange(next); setMode(null); };
  const term = query.trim().toLowerCase();
  const showDirect = directLabel.toLowerCase().includes(term);
  let selectedLabel = directLabel;
  if (selected) selectedLabel = selected.name + " · " + proxyEndpoint(selected);
  else if (value) selectedLabel = proxies.data ? value + " (not found)" : value;
  const matches = (proxies.data ?? []).filter((p) => [p.id, p.name, proxyEndpoint(p), p.tls_server_name ?? ""].some((s) => s.toLowerCase().includes(term)));
  return (
    <>
      <Button {...control} type="button" variant="outline" className="w-full justify-between sm:w-96" onClick={() => { setQuery(""); setMode("pick"); }}>
        <SafeText>{selectedLabel}</SafeText><ChevronsUpDownIcon />
      </Button>
      {mode === "pick" && <Dialog open onOpenChange={(open) => !open && setMode(null)}>
        <DialogContent>
          <DialogHeader><DialogTitle>Choose a proxy</DialogTitle><DialogDescription>{purpose}</DialogDescription></DialogHeader>
          <Input autoFocus aria-label="Search proxies" placeholder="Search proxies" value={query} onChange={(e) => setQuery(e.target.value)} />
          <div className="max-h-64 space-y-1 overflow-y-auto">
            {showDirect && <Button type="button" variant="ghost" className="w-full justify-between" onClick={() => choose(null)}>{directLabel} {!value && <CheckIcon />}</Button>}
            {matches.map((p) => <Button type="button" key={p.id} variant="ghost" className="w-full justify-between" onClick={() => choose(p.id)}>
              <SafeText>{p.name}</SafeText><span className="flex items-center gap-2 font-mono text-small text-muted-foreground">{proxyEndpoint(p)}{value === p.id && <CheckIcon />}</span>
            </Button>)}
            {proxies.isPending && <output>Loading proxies…</output>}
            {proxies.error && <ErrorState error={proxies.error} onRetry={() => void proxies.refetch()} />}
            {proxies.data && term && !showDirect && !matches.length && <p className="text-small text-muted-foreground">No matching proxies.</p>}
          </div>
          <Button type="button" variant="outline" onClick={() => setMode("create")}><PlusIcon /> New proxy</Button>
        </DialogContent>
      </Dialog>}
      {mode === "create" && <ProxyEditor onClose={() => setMode("pick")} onSaved={(p) => choose(p.id)} />}
    </>
  );
}
