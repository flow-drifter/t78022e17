import * as React from "react";
import { CheckIcon, ChevronsUpDownIcon, PlusIcon } from "lucide-react";
import { useEntities } from "@/api/queries";
import type { ControlProps } from "@/components/patterns/field";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { ErrorState } from "@/components/patterns/states";
import { ProxyEditor } from "./proxy-editor";

export function ProxyPicker({ value, onChange, ...control }: ControlProps & { value?: string | null; onChange: (id: string | null) => void }) {
  const proxies = useEntities("proxies");
  const [mode, setMode] = React.useState<"pick" | "create" | null>(null);
  const [query, setQuery] = React.useState("");
  const selected = proxies.data?.find((p) => p.id === value);
  const choose = (next: string | null) => { onChange(next); setMode(null); };
  const term = query.trim().toLowerCase();
  const matches = (proxies.data ?? []).filter((p) => [p.id, p.name, p.address].some((s) => s.toLowerCase().includes(term)));
  return (
    <>
      <Button {...control} type="button" variant="outline" className="w-full justify-between sm:w-96" onClick={() => { setQuery(""); setMode("pick"); }}>
        {selected ? <SafeText>{selected.name + " · " + selected.address}</SafeText> : value ? <SafeText>{proxies.data ? value + " (not found)" : value}</SafeText> : "Direct connection"} <ChevronsUpDownIcon />
      </Button>
      {mode === "pick" && <Dialog open onOpenChange={(open) => !open && setMode(null)}>
        <DialogContent>
          <DialogHeader><DialogTitle>Outbound route</DialogTitle><DialogDescription>Select the route for this provider’s downloads and SQS requests.</DialogDescription></DialogHeader>
          <Input autoFocus aria-label="Search proxies" placeholder="Search by name, ID or address" value={query} onChange={(e) => setQuery(e.target.value)} />
          <div className="max-h-64 space-y-1 overflow-y-auto">
            {"direct connection".includes(term) && <Button type="button" variant="ghost" className="w-full justify-between" onClick={() => choose(null)}>Direct connection {!value && <CheckIcon />}</Button>}
            {matches.map((p) => <Button type="button" key={p.id} variant="ghost" className="w-full justify-between" onClick={() => choose(p.id)}>
              <SafeText>{p.name}</SafeText><span className="flex items-center gap-2 font-mono text-small text-muted-foreground">{p.address}{value === p.id && <CheckIcon />}</span>
            </Button>)}
            {proxies.isPending && <p role="status">Loading proxies…</p>}
            {proxies.error && <ErrorState error={proxies.error} onRetry={() => void proxies.refetch()} />}
            {proxies.data && term && !"direct connection".includes(term) && !matches.length && <p className="text-small text-muted-foreground">No matching proxies.</p>}
          </div>
          <Button type="button" variant="outline" onClick={() => setMode("create")}><PlusIcon /> New proxy</Button>
        </DialogContent>
      </Dialog>}
      {mode === "create" && <ProxyEditor onClose={() => setMode("pick")} onSaved={(p) => choose(p.id)} />}
    </>
  );
}
