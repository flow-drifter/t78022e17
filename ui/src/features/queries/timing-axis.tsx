import { JsonBlock } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { copyText } from "@/features/network/copy";
import { useState } from "react";

export function time(us: number) {
  if (us < 1_000) return `${us.toLocaleString()} µs`;
  if (us < 1_000_000) return `${(us / 1000).toLocaleString(undefined, { maximumFractionDigits: 2 })} ms`;
  return `${(us / 1_000_000).toLocaleString(undefined, { maximumFractionDigits: 2 })} s`;
}

export function axisLimit(end: number) {
  const magnitude = 10 ** Math.floor(Math.log10(Math.max(1, end)));
  const step = Math.max(1, magnitude / 2);
  return 2 * Math.ceil(Math.max(1, end) / (2 * step)) * step;
}

export function Axis({ scale, origin }: { readonly scale: number; readonly origin: string }) {
  return <div className="grid grid-cols-[44%_1fr] items-end px-1 text-caption text-muted-foreground">
    <span>{origin}</span><span className="flex justify-between tabular-nums"><span>0</span><span>{time(scale / 2)}</span><span>{time(scale)}</span></span>
  </div>;
}

export function segment(start: number, end: number, scale: number) {
  const left = 100 * Math.max(0, start) / scale;
  return { left: `min(calc(100% - 1px), ${left}%)`, width: `${Math.max(0, 100 * end / scale - left)}%` };
}

export function TimingJson({ title, value }: { readonly title: string; readonly value: unknown }) {
  const [status, setStatus] = useState("");
  return <Dialog onOpenChange={() => setStatus("")}>
    <DialogTrigger asChild><Button variant="outline" size="sm">View details</Button></DialogTrigger>
    <DialogContent><DialogHeader><DialogTitle>{title} details</DialogTitle><DialogDescription>Recorded JSON for the selected operation.</DialogDescription></DialogHeader>
      <JsonBlock value={value} />
      <div className="flex items-center gap-2"><Button variant="outline" size="sm" onClick={() => {
        void copyText(JSON.stringify(value, null, 2)).then(ok => setStatus(ok ? "Copied" : "Clipboard access unavailable. Select the JSON to copy it."));
      }}>Copy JSON</Button><output className="text-caption">{status}</output></div>
    </DialogContent>
  </Dialog>;
}
