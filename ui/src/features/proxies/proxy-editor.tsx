import * as React from "react";
import { useSaveEntity, useSecrets } from "@/api/queries";
import { errorMessage } from "@/api/errors";
import type { ProxyDef } from "@/api/types";
import { Field } from "@/components/patterns/field";
import { IdSelect } from "@/components/patterns/select";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { IdField, useDerivedId } from "@/features/lists/id-field";
import { NewSecretDialog, secretReference } from "@/features/secrets/secret-picker";
import { ErrorState } from "@/components/patterns/states";

export function ProxyEditor({ saved, onSaved, onClose }: { saved?: ProxyDef; onSaved: (proxy: ProxyDef) => void; onClose: () => void }) {
  const save = useSaveEntity("proxies");
  const secrets = useSecrets();
  const [name, setName] = React.useState(saved?.name ?? "");
  const id = useDerivedId("proxy", name, saved?.id);
  const [newSecret, setNewSecret] = React.useState<"username" | "password" | null>(null);
  const [address, setAddress] = React.useState(saved?.address ?? "");
  const [authenticated, setAuthenticated] = React.useState(Boolean(saved?.authentication));
  const [username, setUsername] = React.useState(saved?.authentication?.username_secret ?? "");
  const [password, setPassword] = React.useState(saved?.authentication?.password_secret ?? "");
  const options = (secrets.data ?? []).map((secret) => ({ value: secret.reference, label: secret.has_value ? secret.name : secret.name + " (no value)" }));
  const submit = async (event: React.SubmitEvent) => {
    event.preventDefault();
    event.stopPropagation();
    const body: ProxyDef = { name: name.trim(), id: id.id, address: address.trim() };
    if (authenticated) body.authentication = { username_secret: username, password_secret: password };
    await save.mutateAsync({ id: saved?.id, base: saved, body });
    onSaved(body);
  };
  return (
    <Dialog open onOpenChange={(open) => { if (!open && !save.isPending) onClose(); }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{saved ? "Edit proxy" : "New proxy"}</DialogTitle>
          <DialogDescription>Connect to a SOCKS5 server by IP. The proxy resolves HTTPS destination names.</DialogDescription>
        </DialogHeader>
        <form className="space-y-4" onSubmit={(e) => void submit(e).catch(() => {})}>
          <Field label="Name" required>{(c) => <Input {...c} required autoComplete="off" maxLength={128} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
          {saved
            ? <Field label="ID">{(control) => <Input {...control} className="font-mono" disabled value={saved.id} />}</Field>
            : <IdField label="ID" state={id} />}
          <Field label="Proxy address" required help="IPv4 or bracketed IPv6 with a TCP port. Core must be able to reach this address.">
            {(c) => <Input {...c} className="font-mono" required placeholder="192.0.2.10:1080" value={address} onChange={(e) => setAddress(e.target.value)} />}
          </Field>
          <Field label="Authentication">{(c) => <IdSelect {...c} value={authenticated ? "password" : "none"} options={[{ value: "none", label: "None" }, { value: "password", label: "Username and password" }]} onChange={(v) => setAuthenticated(v === "password")} />}</Field>
          {authenticated && <>
            <p className="text-small text-muted-foreground">SOCKS5 sends these credentials over the connection to the proxy. Use a trusted network. HTTPS keeps its destination certificate checks.</p>
            <Field label="Username secret" required aside={<Button type="button" size="sm" variant="link" onClick={() => setNewSecret("username")}>New secret</Button>}>{(c) => <IdSelect {...c} value={username || null} options={options} onChange={(v) => setUsername(v ?? "")} />}</Field>
            <Field label="Password secret" required aside={<Button type="button" size="sm" variant="link" onClick={() => setNewSecret("password")}>New secret</Button>}>{(c) => <IdSelect {...c} value={password || null} options={options} onChange={(v) => setPassword(v ?? "")} />}</Field>
            {secrets.error && <ErrorState error={secrets.error} onRetry={() => void secrets.refetch()} />}
          </>}
          {save.error && <p role="alert" className="text-small text-critical-foreground">{errorMessage(save.error)}</p>}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
            <Button type="submit" disabled={!name.trim() || !id.valid || save.isPending || (authenticated && (!username || !password))}>{saved ? "Save proxy" : "Create proxy"}</Button>
          </DialogFooter>
        </form>
        {newSecret && <NewSecretDialog label={newSecret} taken={new Set((secrets.data ?? []).map((s) => s.name))}
          onClose={() => setNewSecret(null)} onStored={(created) => {
            (newSecret === "username" ? setUsername : setPassword)(secretReference(created));
            setNewSecret(null);
          }} />}
      </DialogContent>
    </Dialog>
  );
}
