import * as React from "react";
import { useSaveEntity, useSecrets } from "@/api/queries";
import { errorMessage } from "@/api/errors";
import type { ProxyDef } from "@/api/types";
import { Field } from "@/components/patterns/field";
import { IdSelect } from "@/components/patterns/select";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Input } from "@/components/ui/input";
import { IdField, useDerivedId } from "@/features/lists/id-field";
import { NewSecretDialog, secretReference } from "@/features/secrets/secret-picker";
import { ErrorState } from "@/components/patterns/states";
import { TrustStorePicker } from "@/features/trust-stores/trust-store-picker";

const NEW_SECRET = "new-secret";

function initialUsername(auth: ProxyDef["authentication"]) {
  if (auth && "username_secret" in auth) {
    return { source: "secret", secret: auth.username_secret, text: "" };
  }
  return { source: "plain", secret: "", text: auth?.username ?? "" };
}

function validatePlainUsername(username: string, protocol: NonNullable<ProxyDef["protocol"]>) {
  if (new TextEncoder().encode(username).length > 255) return "Use at most 255 UTF-8 bytes.";
  if (protocol !== "socks5" && /[:\p{Cc}]/u.test(username)) {
    return "HTTP and HTTPS proxy usernames cannot contain colons or control characters.";
  }
  return undefined;
}

export function ProxyEditor({ saved, onSaved, onClose }: Readonly<{ saved?: ProxyDef; onSaved: (proxy: ProxyDef) => void; onClose: () => void }>) {
  const save = useSaveEntity("proxies");
  const secrets = useSecrets();
  const [name, setName] = React.useState(saved?.name ?? "");
  const id = useDerivedId("proxy", name, saved?.id);
  const [newSecret, setNewSecret] = React.useState<"username" | "password" | null>(null);
  const [protocol, setProtocol] = React.useState<NonNullable<ProxyDef["protocol"]>>(saved?.protocol ?? "socks5");
  const [tlsName, setTlsName] = React.useState(saved?.tls_server_name ?? "");
  const [trustStore, setTrustStore] = React.useState<string | null>(saved?.trust_store ?? null);
  const [address, setAddress] = React.useState(saved?.address ?? "");
  const [authenticated, setAuthenticated] = React.useState(Boolean(saved?.authentication));
  const initial = initialUsername(saved?.authentication);
  const [usernameSource, setUsernameSource] = React.useState(initial.source);
  const [usernameSecret, setUsernameSecret] = React.useState(initial.secret);
  const [plainUsername, setPlainUsername] = React.useState(initial.text);
  const isPlain = usernameSource === "plain";
  const usernameError = isPlain ? validatePlainUsername(plainUsername, protocol) : undefined;
  const validUsername = isPlain ? Boolean(plainUsername) && !usernameError : Boolean(usernameSecret);
  const [password, setPassword] = React.useState(saved?.authentication?.password_secret ?? "");
  const options = (secrets.data ?? []).map((secret) => ({ value: secret.reference, label: secret.has_value ? secret.name : secret.name + " (no value)" }));
  options.push({ value: NEW_SECRET, label: "New secret…" });
  function chooseSecret(field: "username" | "password", value: string | null) {
    if (value === NEW_SECRET) {
      if (secrets.isSuccess) setNewSecret(field);
    } else {
      (field === "username" ? setUsernameSecret : setPassword)(value ?? "");
    }
  }
  const submit = async (event: React.SubmitEvent) => {
    event.preventDefault();
    event.stopPropagation();
    if (!address.trim()) return;
    const body: ProxyDef = { name: name.trim(), id: id.id, address: address.trim(), protocol };
    if (protocol === "https" && tlsName.trim()) body.tls_server_name = tlsName.trim();
    // Only an HTTPS proxy has a certificate of its own to check (core refuses a store on the others).
    if (protocol === "https" && trustStore) body.trust_store = trustStore;
    if (authenticated) {
      if (!validUsername || !password) return;
      body.authentication = isPlain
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
          <DialogDescription>Core verifies the destination certificate through the proxy.</DialogDescription>
        </DialogHeader>
        <form className="space-y-3" onSubmit={(e) => void submit(e).catch(() => {})}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Name" required>{(c) => <Input {...c} required autoComplete="off" maxLength={128} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
            {saved
              ? <Field label="ID">{(control) => <Input {...control} className="font-mono" disabled value={saved.id} />}</Field>
              : <IdField label="ID" state={id} />}
          </div>
          <div className="grid gap-3 sm:grid-cols-[8rem_1fr]">
            <Field label="Protocol">{(c) => <IdSelect {...c} value={protocol}
              options={[{ value: "socks5", label: "SOCKS5" }, { value: "http", label: "HTTP" }, { value: "https", label: "HTTPS" }]}
              onChange={(v) => { if (v === "socks5" || v === "http" || v === "https") setProtocol(v); }} />}</Field>
            <Field label="Proxy address" required>
              {(c) => <Input {...c} className="font-mono" required placeholder={{socks5: "192.0.2.10:1080", http: "192.0.2.10:3128", https: "192.0.2.10:8443"}[protocol]} value={address} onChange={(e) => setAddress(e.target.value)} />}
            </Field>
          </div>
          <p className="text-small text-muted-foreground">Use an IPv4 or bracketed IPv6 address and port reachable from core.</p>
          {protocol === "https" &&
            <Field label="TLS server name" help="The name on the proxy's certificate. Leave blank to verify the IP address.">
              {(c) => <Input {...c} placeholder="proxy.example.com" autoComplete="off" spellCheck={false} value={tlsName} onChange={(e) => setTlsName(e.target.value)} />}
            </Field>}
          {protocol === "https" &&
            <Field label="Trust store" help="The certificate authorities that vouch for this proxy's own certificate.">
              {(c) => <TrustStorePicker {...c} value={trustStore} onChange={setTrustStore}
                purpose="The certificate authorities that vouch for this proxy's own certificate. They never vouch for the servers reached through it." />}
            </Field>}
          <label className="flex items-center gap-2 text-body font-medium">
            <Switch checked={authenticated} onCheckedChange={setAuthenticated} />
            Proxy authentication
          </label>
          {authenticated && <>
            <Field label="Username" required
              help={isPlain ? "Visible in configuration and exports." : undefined}
              error={usernameError}
              aside={<Button variant="link" size="sm" className="h-auto px-0 py-0.5 font-sans text-small font-medium"
                onClick={() => setUsernameSource(isPlain ? "secret" : "plain")}>
                {isPlain ? "Use a stored secret" : "Enter as text"}
              </Button>}>
              {(control) => isPlain
                ? <Input {...control} required autoComplete="off" spellCheck={false} value={plainUsername} onChange={(e) => setPlainUsername(e.target.value)} />
                : <IdSelect {...control} placeholder="Choose a global secret…" optionsReady={secrets.isSuccess} disabled={!secrets.isSuccess}
                    value={usernameSecret || null} options={options} onChange={(v) => chooseSecret("username", v)} />}
            </Field>
            <Field label="Password secret" required>
              {(control) => <IdSelect {...control} placeholder="Choose a global secret…" optionsReady={secrets.isSuccess} disabled={!secrets.isSuccess}
                  value={password || null} options={options} onChange={(v) => chooseSecret("password", v)} />}
            </Field>
            {protocol !== "https" && <p className="text-small text-muted-foreground">This protocol sends credentials unencrypted to the proxy. Use a trusted network.</p>}
            {secrets.error && <ErrorState error={secrets.error} onRetry={() => void secrets.refetch()} />}
          </>}
          {save.error && <p role="alert" className="text-small text-critical-foreground">{errorMessage(save.error)}</p>}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
            <Button type="submit" disabled={!name.trim() || !address.trim() || !id.valid || save.isPending || (authenticated && (!validUsername || !password))}>{saved ? "Save proxy" : "Create proxy"}</Button>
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
