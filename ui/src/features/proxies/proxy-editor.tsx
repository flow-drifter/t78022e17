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

const usernameSources = [["plain", "Plain text"], ["secret", "Global secret"]] as const;

export function ProxyEditor({ saved, onSaved, onClose }: Readonly<{ saved?: ProxyDef; onSaved: (proxy: ProxyDef) => void; onClose: () => void }>) {
  const save = useSaveEntity("proxies");
  const secrets = useSecrets();
  const [name, setName] = React.useState(saved?.name ?? "");
  const id = useDerivedId("proxy", name, saved?.id);
  const [newSecret, setNewSecret] = React.useState<"username" | "password" | null>(null);
  const [address, setAddress] = React.useState(saved?.address ?? "");
  const [authenticated, setAuthenticated] = React.useState(Boolean(saved?.authentication));
  const auth = saved?.authentication;
  const [usernameSource, setUsernameSource] = React.useState(auth && "username_secret" in auth ? "secret" : "plain");
  const [usernameSecret, setUsernameSecret] = React.useState(auth && "username_secret" in auth ? auth.username_secret : "");
  const [plainUsername, setPlainUsername] = React.useState(auth && "username" in auth ? auth.username : "");
  const usernameBytes = new TextEncoder().encode(plainUsername).length;
  const validUsername = usernameSource === "plain" ? usernameBytes > 0 && usernameBytes <= 255 : Boolean(usernameSecret);
  const [password, setPassword] = React.useState(saved?.authentication?.password_secret ?? "");
  const options = (secrets.data ?? []).map((secret) => ({ value: secret.reference, label: secret.has_value ? secret.name : secret.name + " (no value)" }));
  const submit = async (event: React.SubmitEvent) => {
    event.preventDefault();
    event.stopPropagation();
    const body: ProxyDef = { name: name.trim(), id: id.id, address: address.trim() };
    if (authenticated) {
      if (!validUsername || !password) return;
      body.authentication = usernameSource === "plain"
        ? { username: plainUsername, password_secret: password }
        : { username_secret: usernameSecret, password_secret: password };
    }
    await save.mutateAsync({ id: saved?.id, base: saved, body });
    onSaved(body);
  };
  return (
    <Dialog open onOpenChange={(open) => { if (!open && !save.isPending) onClose(); }}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{saved ? "Edit proxy" : "New proxy"}</DialogTitle>
          <DialogDescription>Connect to a SOCKS5 server by IP. The proxy resolves HTTPS destination names.</DialogDescription>
        </DialogHeader>
        <form className="space-y-3" onSubmit={(e) => void submit(e).catch(() => {})}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Name" required>{(c) => <Input {...c} required autoComplete="off" maxLength={128} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
            {saved
              ? <Field label="ID">{(control) => <Input {...control} className="font-mono" disabled value={saved.id} />}</Field>
              : <IdField label="ID" state={id} />}
          </div>
          <Field label="Proxy address" required help="IPv4 or bracketed IPv6 with a TCP port. Core must be able to reach this address.">
            {(c) => <Input {...c} className="font-mono" required placeholder="192.0.2.10:1080" value={address} onChange={(e) => setAddress(e.target.value)} />}
          </Field>
          <Field label="Authentication">{(c) => <IdSelect {...c} value={authenticated ? "password" : "none"} options={[{ value: "none", label: "None" }, { value: "password", label: "Username and password" }]} onChange={(v) => setAuthenticated(v === "password")} />}</Field>
          {authenticated && <>
            <p className="text-small text-muted-foreground">SOCKS5 sends these credentials over the connection to the proxy. Use a trusted network. HTTPS keeps its destination certificate checks.</p>
            <fieldset className="space-y-1.5">
              <legend className="text-small font-medium">Username source</legend>
              <div className="flex gap-5">
                {usernameSources.map(([source, label]) => (
                  <label key={source} className="flex items-center gap-2 text-body">
                    <input type="radio" name="proxy-username-source" checked={usernameSource === source} onChange={() => setUsernameSource(source)} />
                    {label}
                  </label>
                ))}
              </div>
            </fieldset>
            {usernameSource === "plain"
              ? <Field label="Username" required help="Visible in configuration and exports." error={usernameBytes > 255 ? "Use at most 255 UTF-8 bytes." : undefined}>
                  {(control) => <Input {...control} required autoComplete="off" spellCheck={false} value={plainUsername} onChange={(e) => setPlainUsername(e.target.value)} />}
                </Field>
              : <Field label="Username secret" required aside={<Button type="button" size="sm" variant="link" disabled={!secrets.isSuccess} onClick={() => setNewSecret("username")}>New secret</Button>}>
                  {(control) => <IdSelect {...control} value={usernameSecret || null} options={options} onChange={(v) => setUsernameSecret(v ?? "")} />}
                </Field>}
            <Field label="Password secret" required help="Stored in global Secrets." aside={<Button type="button" size="sm" variant="link" disabled={!secrets.isSuccess} onClick={() => setNewSecret("password")}>New secret</Button>}>{(c) => <IdSelect {...c} value={password || null} options={options} onChange={(v) => setPassword(v ?? "")} />}</Field>
            {secrets.error && <ErrorState error={secrets.error} onRetry={() => void secrets.refetch()} />}
          </>}
          {save.error && <p role="alert" className="text-small text-critical-foreground">{errorMessage(save.error)}</p>}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
            <Button type="submit" disabled={!name.trim() || !id.valid || save.isPending || (authenticated && (!validUsername || !password))}>{saved ? "Save proxy" : "Create proxy"}</Button>
          </DialogFooter>
        </form>
        {newSecret && secrets.isSuccess && <NewSecretDialog label={newSecret} taken={new Set(secrets.data.map((s) => s.name))}
          onClose={() => setNewSecret(null)} onStored={(created) => {
            (newSecret === "username" ? setUsernameSecret : setPassword)(secretReference(created));
            setNewSecret(null);
          }} />}
      </DialogContent>
    </Dialog>
  );
}
