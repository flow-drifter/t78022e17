import * as React from "react";
import { useSaveEntity } from "@/api/queries";
import { errorMessage } from "@/api/errors";
import type { ProxyDef } from "@/api/types";
import { Field } from "@/components/patterns/field";
import { IdSelect } from "@/components/patterns/select";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Input } from "@/components/ui/input";
import { IdField, useDerivedId } from "@/features/lists/id-field";
import { SecretField, TextOrSecretField } from "@/features/secrets/secret-fields";
import { secretNameOf } from "@/lib/secret-refs";
import { TrustStorePicker } from "@/features/trust-stores/trust-store-picker";

/** The username as its field holds it: typed text, or the reference to a stored secret. */
function initialUsername(auth: ProxyDef["authentication"]): string {
  if (auth && "username_secret" in auth) return auth.username_secret;
  return auth?.username ?? "";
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
  const [name, setName] = React.useState(saved?.name ?? "");
  const id = useDerivedId("proxy", name, saved?.id);
  const [protocol, setProtocol] = React.useState<NonNullable<ProxyDef["protocol"]>>(saved?.protocol ?? "socks5");
  const [tlsName, setTlsName] = React.useState(saved?.tls_server_name ?? "");
  const [trustStore, setTrustStore] = React.useState<string | null>(saved?.trust_store ?? null);
  const [address, setAddress] = React.useState(saved?.address ?? "");
  const [authenticated, setAuthenticated] = React.useState(Boolean(saved?.authentication));
  // Typed text or a stored secret's reference; the password is always a stored secret's.
  const [username, setUsername] = React.useState(initialUsername(saved?.authentication));
  // A stored literal that reads as a reference stays a literal until the field is changed.
  const [literal, setLiteral] = React.useState(Boolean(saved?.authentication && !("username_secret" in saved.authentication)));
  const isPlain = literal || secretNameOf(username) === null;
  const usernameError = isPlain ? validatePlainUsername(username, protocol) : undefined;
  const validUsername = Boolean(username) && !usernameError;
  const [password, setPassword] = React.useState(saved?.authentication?.password_secret ?? "");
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
        ? { username, password_secret: password }
        : { username_secret: username, password_secret: password };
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
            <Field label="Username" required help={isPlain ? "Typed here, visible in configuration and exports; or a stored secret." : undefined} error={usernameError}>
              {(control) => <TextOrSecretField control={control} label="Username" value={username} literal={literal} onChange={(v) => { setLiteral(false); setUsername(v ?? ""); }} />}
            </Field>
            <Field label="Password" required help="Always a stored secret.">
              {(control) => <SecretField control={control} label="Password" value={password} onChange={(v) => setPassword(v ?? "")} />}
            </Field>
            {protocol !== "https" && <p className="text-small text-muted-foreground">This protocol sends credentials unencrypted to the proxy. Use a trusted network.</p>}
          </>}
          {save.error && <p role="alert" className="text-small text-critical-foreground">{errorMessage(save.error)}</p>}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
            <Button type="submit" disabled={!name.trim() || !address.trim() || !id.valid || save.isPending || (authenticated && (!validUsername || !password))}>{saved ? "Save proxy" : "Create proxy"}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
