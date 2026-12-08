import * as React from "react";
import { useSaveEntity } from "@/api/queries";
import { errorMessage } from "@/api/errors";
import type { SqsQueueDef } from "@/api/types";
import { Field } from "@/components/patterns/field";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { IdField, useDerivedId } from "@/features/lists/id-field";
import { ProxyPicker } from "@/features/proxies/proxy-picker";
import { SecretField, TextOrSecretField } from "@/features/secrets/secret-fields";
import { QUEUE_URL } from "./data";

/** Creates or edits an SQS queue: where it is, the AWS keys that read it, and its proxy. */
export function SqsQueueEditor({ saved, onSaved, onClose }: Readonly<{ saved?: SqsQueueDef; onSaved: (queue: SqsQueueDef) => void; onClose: () => void }>) {
  const save = useSaveEntity("sqs-queues");
  const [name, setName] = React.useState(saved?.name ?? "");
  const id = useDerivedId("queue", name, saved?.id);
  const [url, setUrl] = React.useState(saved?.queue_url ?? "");
  const [keyId, setKeyId] = React.useState(saved?.access_key_id ?? "");
  const [secretKey, setSecretKey] = React.useState(saved?.secret_access_key ?? "");
  const [proxy, setProxy] = React.useState<string | null>(saved?.proxy ?? null);
  const urlError = url.trim() && !QUEUE_URL.test(url.trim()) ? "Use https://sqs.<region>.amazonaws.com/<12-digit account>/<queue name>." : undefined;
  const ready = Boolean(name.trim() && id.valid && url.trim() && !urlError && keyId && secretKey);
  const submit = async (event: React.SubmitEvent) => {
    event.preventDefault();
    event.stopPropagation();
    if (!ready) return;
    const body: SqsQueueDef = { id: id.id, name: name.trim(), queue_url: url.trim(), access_key_id: keyId, secret_access_key: secretKey };
    if (proxy) body.proxy = proxy;
    await save.mutateAsync({ id: saved?.id, base: saved, body });
    onSaved(body);
  };
  return (
    <Dialog open onOpenChange={(open) => { if (!open && !save.isPending) onClose(); }}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{saved ? "Edit SQS queue" : "New SQS queue"}</DialogTitle>
          <DialogDescription>Core reads the queue once for every feed provider that subscribes to it, and deletes each message it reads.</DialogDescription>
        </DialogHeader>
        <form className="space-y-3" onSubmit={(e) => void submit(e).catch(() => {})}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Name" required>{(c) => <Input {...c} required autoComplete="off" maxLength={128} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
            {saved
              ? <Field label="ID">{(control) => <Input {...control} className="font-mono" disabled value={saved.id} />}</Field>
              : <IdField label="ID" state={id} />}
          </div>
          <Field label="Queue URL" required error={urlError}>
            {(c) => <Input {...c} className="font-mono" required autoComplete="off" spellCheck={false} placeholder="https://sqs.eu-west-1.amazonaws.com/123456789012/lists" value={url} onChange={(e) => setUrl(e.target.value)} />}
          </Field>
          <Field label="Access key id" required help="Allowed sqs:ReceiveMessage and sqs:DeleteMessage on this queue only. Typed here, or a stored secret.">
            {(control) => <TextOrSecretField control={control} label="Access key id" value={keyId} onChange={(v) => setKeyId(v ?? "")} />}
          </Field>
          <Field label="Secret access key" required help="Always a stored secret.">
            {(control) => <SecretField control={control} label="Secret access key" value={secretKey} onChange={(v) => setSecretKey(v ?? "")} />}
          </Field>
          <Field label="Proxy" help="Its SQS requests go through this proxy, with no direct fallback.">
            {(c) => <ProxyPicker {...c} value={proxy} onChange={setProxy} purpose="Use a saved proxy for this queue's SQS requests, or connect directly." />}
          </Field>
          {save.error && <p role="alert" className="text-small text-critical-foreground">{errorMessage(save.error)}</p>}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
            <Button type="submit" disabled={!ready || save.isPending}>{saved ? "Save queue" : "Create queue"}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
