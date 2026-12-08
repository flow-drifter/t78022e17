import * as React from "react";
import { useEdges, useSaveEntity } from "@/api/queries";
import { errorMessage } from "@/api/errors";
import type { ProxyDef } from "@/api/types";
import { Field } from "@/components/patterns/field";
import { IdSelect } from "@/components/patterns/select";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Checkbox } from "@/components/ui/checkbox";
import { SafeText } from "@/components/patterns/text";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { IdField, useDerivedId } from "@/features/lists/id-field";
import { SecretField, TextOrSecretField } from "@/features/secrets/secret-fields";
import { secretNameOf } from "@/lib/secret-refs";
import { TrustStorePicker } from "@/features/trust-stores/trust-store-picker";
import { PROTOCOLS, isProtocol } from "./proxy-endpoint";

type Auth = NonNullable<ProxyDef["authentication"]>;

/** The username as its field holds it: typed text, or the reference to a stored secret. */
function initialUsername(auth: ProxyDef["authentication"]): string {
  if (!auth || "client_certificate" in auth) return "";
  if ("username_secret" in auth) return auth.username_secret;
  return auth.username;
}

/** An mTLS tunnel's client certificate (#327), if `auth` is one. */
function clientCertificate(auth: ProxyDef["authentication"]): Extract<Auth, { client_certificate: string }> | undefined {
  return auth && "client_certificate" in auth ? auth : undefined;
}

function validatePlainUsername(username: string, protocol: NonNullable<ProxyDef["protocol"]>) {
  if (new TextEncoder().encode(username).length > 255) return "Use at most 255 UTF-8 bytes.";
  if (protocol !== "socks5" && /[:\p{Cc}]/u.test(username)) {
    return "HTTP and HTTPS proxy usernames cannot contain colons or control characters.";
  }
  return undefined;
}

type Reach = NonNullable<ProxyDef["reachable_from"]>;
type EdgeChoice = "none" | "all" | "listed";

/** Where a proxy can be reached from, as its form edits it (#66). New proxies: core alone. */
function initialReach(saved: ProxyDef | undefined): { core: boolean; edges: EdgeChoice; listed: string[] } {
  const r: Reach | undefined = saved?.reachable_from;
  const edges = r?.edges;
  if (edges === "all") return { core: r?.core ?? true, edges: "all", listed: [] };
  const listed = Array.isArray(edges) ? edges : [];
  return { core: r?.core ?? true, edges: listed.length ? "listed" : "none", listed };
}

/** The `reachable_from` a form's choices save. */
export function reachOf(core: boolean, edges: EdgeChoice, listed: string[]): Reach {
  if (edges === "all") return { core, edges: "all" };
  return { core, edges: edges === "listed" ? listed : [] };
}

export function ProxyEditor({ saved, onSaved, onClose }: Readonly<{ saved?: ProxyDef; onSaved: (proxy: ProxyDef) => void; onClose: () => void }>) {
  const save = useSaveEntity("proxies");
  const edgeList = useEdges();
  const reach0 = initialReach(saved);
  const [reachCore, setReachCore] = React.useState(reach0.core);
  const [reachEdges, setReachEdges] = React.useState<EdgeChoice>(reach0.edges);
  const [reachListed, setReachListed] = React.useState<string[]>(reach0.listed);
  const [name, setName] = React.useState(saved?.name ?? "");
  const id = useDerivedId("proxy", name, saved?.id);
  const [protocol, setProtocol] = React.useState<NonNullable<ProxyDef["protocol"]>>(saved?.protocol ?? "socks5");
  const [tlsName, setTlsName] = React.useState(saved?.tls_server_name ?? "");
  const [trustStore, setTrustStore] = React.useState<string | null>(saved?.trust_store ?? null);
  const [address, setAddress] = React.useState(saved?.address ?? "");
  const savedCertificate = clientCertificate(saved?.authentication);
  const [authenticated, setAuthenticated] = React.useState(Boolean(saved?.authentication) && !savedCertificate);
  const [certificate, setCertificate] = React.useState(savedCertificate?.client_certificate ?? "");
  const [clientKey, setClientKey] = React.useState(savedCertificate?.client_key_secret ?? "");
  const mtls = protocol === "mtls_tunnel";
  // An HTTPS proxy and an mTLS tunnel's relay present a certificate of their own to check.
  const ownTls = protocol === "https" || mtls;
  // Typed text or a stored secret's reference; the password is always a stored secret's.
  const [username, setUsername] = React.useState(initialUsername(saved?.authentication));
  // A stored literal that reads as a reference stays a literal until the field is changed.
  const [literal, setLiteral] = React.useState(Boolean(saved?.authentication && "username" in saved.authentication));
  const isPlain = literal || secretNameOf(username) === null;
  const usernameError = isPlain ? validatePlainUsername(username, protocol) : undefined;
  const validUsername = Boolean(username) && !usernameError;
  const [password, setPassword] = React.useState(saved?.authentication && "password_secret" in saved.authentication ? saved.authentication.password_secret : "");
  const missingCertificate = mtls && (!certificate.trim() || !clientKey);
  const submit = async (event: React.SubmitEvent) => {
    event.preventDefault();
    event.stopPropagation();
    if (!address.trim()) return;
    const body: ProxyDef = { name: name.trim(), id: id.id, address: address.trim(), protocol, reachable_from: reachOf(reachCore, reachEdges, reachListed) };
    if (ownTls && tlsName.trim()) body.tls_server_name = tlsName.trim();
    // Only an HTTPS proxy or an mTLS tunnel has a certificate of its own to check (core refuses a
    // store on the others).
    if (ownTls && trustStore) body.trust_store = trustStore;
    if (mtls) {
      if (missingCertificate) return;
      body.authentication = { client_certificate: certificate.trim() + "\n", client_key_secret: clientKey };
    } else if (authenticated) {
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
              options={PROTOCOLS}
              onChange={(v) => { if (v && isProtocol(v)) setProtocol(v); }} />}</Field>
            <Field label="Proxy address" required>
              {(c) => <Input {...c} className="font-mono" required placeholder={{socks5: "192.0.2.10:1080", http: "192.0.2.10:3128", https: "192.0.2.10:8443", mtls_tunnel: "192.0.2.10:443"}[protocol]} value={address} onChange={(e) => setAddress(e.target.value)} />}
            </Field>
          </div>
          <p className="text-small text-muted-foreground">Use an IPv4 or bracketed IPv6 address and port, the same from everywhere that reaches it.</p>
          <fieldset className="grid gap-1.5" aria-describedby="proxy-reach-help">
            <legend className="mb-1 text-body font-medium">Reachable from</legend>
            <p id="proxy-reach-help" className="text-small text-muted-foreground">
              Where this address can be reached. A save that would use the proxy somewhere outside this is refused, naming what uses it.
            </p>
            <label className="flex items-center gap-2 text-body">
              <Checkbox checked={reachCore} onCheckedChange={(c) => setReachCore(c === true)} aria-label="Core" />
              Core
            </label>
            <Field label="Edges">{(c) => <IdSelect {...c} value={reachEdges}
              options={[{ value: "none", label: "No edge" }, { value: "all", label: "Every edge" }, { value: "listed", label: "Chosen edges" }]}
              onChange={(v) => { if (v === "none" || v === "all" || v === "listed") setReachEdges(v); }} />}</Field>
            {reachEdges === "listed" && (
              <ul aria-label="Edges that reach it" className="divide-y rounded-md border">
                {[
                  ...(edgeList.data ?? []).map((e) => ({ eid: e.id ?? "", label: e.name || e.id || "" })),
                  // Listed edges that no longer exist (core warns): shown so they can be cleared.
                  ...reachListed.filter((x) => edgeList.data && !edgeList.data.some((e) => e.id === x)).map((x) => ({ eid: x, label: `${x} (no longer exists)` })),
                ].map(({ eid, label }) => {
                  const on = reachListed.includes(eid);
                  return (
                    <li key={eid} className="px-3 py-1.5">
                      <label className="flex items-center gap-2 text-body">
                        <Checkbox checked={on} aria-label={label}
                          onCheckedChange={(c) => setReachListed(c === true ? [...reachListed, eid] : reachListed.filter((x) => x !== eid))} />
                        <SafeText>{label}</SafeText>
                      </label>
                    </li>
                  );
                })}
                {edgeList.data?.length === 0 && <li className="px-3 py-1.5 text-small text-muted-foreground">No edge is added yet.</li>}
              </ul>
            )}
          </fieldset>
          {mtls && <p className="text-small text-muted-foreground">
            The relay forwards every connection to one origin of its own choosing. Everything routed through it must be served there: each request still checks its destination's own certificate inside.
          </p>}
          {ownTls &&
            <Field label="TLS server name" help="The name on the proxy's certificate. Leave blank to verify the IP address.">
              {(c) => <Input {...c} placeholder="proxy.example.com" autoComplete="off" spellCheck={false} value={tlsName} onChange={(e) => setTlsName(e.target.value)} />}
            </Field>}
          {ownTls &&
            <Field label="Trust store" help="The certificate authorities that vouch for this proxy's own certificate.">
              {(c) => <TrustStorePicker {...c} value={trustStore} onChange={setTrustStore}
                purpose="The certificate authorities that vouch for this proxy's own certificate. They never vouch for the servers reached through it." />}
            </Field>}
          {mtls && <>
            <Field label="Client certificate" required help="The PEM certificate chain shown to the relay, never to the servers reached through it. Visible in configuration and exports.">
              {(c) => <Textarea {...c} required rows={6} spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----" className="font-mono text-small" value={certificate} onChange={(e) => setCertificate(e.target.value)} />}
            </Field>
            <Field label="Client key" required help="Its PEM private key, always a stored secret.">
              {(control) => <SecretField control={control} label="Client key" value={clientKey} onChange={(v) => setClientKey(v ?? "")} />}
            </Field>
          </>}
          {!mtls && <label className="flex items-center gap-2 text-body font-medium">
            <Switch checked={authenticated} onCheckedChange={setAuthenticated} />
            Proxy authentication
          </label>}
          {!mtls && authenticated && <>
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
            <Button type="submit" disabled={!name.trim() || !address.trim() || !id.valid || save.isPending || missingCertificate || (!mtls && authenticated && (!validUsername || !password))}>{saved ? "Save proxy" : "Create proxy"}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
