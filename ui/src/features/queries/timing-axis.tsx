import { JsonBlock } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { copyText } from "@/features/network/copy";
import { useState, type CSSProperties } from "react";
import "./waterfall.css";

export function time(us: number) {
  if (us < 1_000) return `${us.toLocaleString()} µs`;
  if (us < 1_000_000) return `${(us / 1000).toLocaleString(undefined, { maximumFractionDigits: 2 })} ms`;
  return `${(us / 1_000_000).toLocaleString(undefined, { maximumFractionDigits: 2 })} s`;
}

export function axisLimit(end: number) {
  // Four equal intervals, with readable tick labels even when the end just crosses a decade.
  const quarter = Math.max(1, end / 4);
  const magnitude = 10 ** Math.floor(Math.log10(quarter));
  const step = [1, 1.25, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find(n => n * magnitude >= quarter) ?? 10;
  return 4 * Math.ceil(step * magnitude);
}

export function Axis({ scale, origin, column }: { readonly scale: number; readonly origin: string; readonly column: string }) {
  return <div className="waterfall-grid waterfall-axis">
    <span>{origin}</span>
    <span className="waterfall-ticks">
      {scale > 0 && [0, 1, 2, 3, 4].map(i => <span key={i} style={{ left: `${i * 25}%` }}>{i === 0 ? "0" : time(scale * i / 4)}</span>)}
    </span>
    <span className="text-right">{column}</span>
  </div>;
}

export function markerPosition(end: number, scale: number): CSSProperties {
  return { left: `${scale > 0 ? 100 * Math.min(end, scale) / scale : 0}%` };
}

export function segment(start: number, end: number, scale: number) {
  const left = scale > 0 ? 100 * Math.max(0, Math.min(start, scale)) / scale : 0;
  const right = scale > 0 ? 100 * Math.min(end, scale) / scale : 0;
  return { left: `min(calc(100% - 1px), ${left}%)`, width: `${Math.max(0, right - left)}%` };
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
