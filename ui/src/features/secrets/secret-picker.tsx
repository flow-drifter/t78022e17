// The secret picker (#122): beside each field of a provider's settings that takes a
// `${secret:name}` reference, a menu of the stored secrets and a way to store a new one, so the
// form being filled in is never left. Values are written, never read back.
import * as React from "react";
import { KeyRoundIcon, PlusIcon } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { qk, useSecrets } from "@/api/queries";
import { Field } from "@/components/patterns/field";
import { SecretPickerContext, type SecretPickerProps } from "@/components/schema-form/schema-form";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";

/** Core's rule for a secret's name. */
export const SECRET_NAME = /^[a-z0-9_-]{1,64}$/;

/** How a provider's settings refer to the secret `name`. */
export const secretReference = (name: string) => `\${secret:${name}}`;

/** The picker beside one field: pick a stored secret, or store a new one and use it. */
export function SecretPicker({ label, value, onPick, disabled }: SecretPickerProps) {
  const secrets = useSecrets();
  const [creating, setCreating] = React.useState(false);
  const used = new Set([...value.matchAll(/\$\{secret:([^}]*)\}/g)].map((m) => m[1]));
  const list = secrets.data ?? [];
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button type="button" variant="outline" size="sm" className="h-9" disabled={disabled} aria-label={`Use a secret for ${label}`}>
            <KeyRoundIcon /> Secret
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="max-w-xs">
          <DropdownMenuLabel>Use a stored secret</DropdownMenuLabel>
          {secrets.data === undefined ? (
            <DropdownMenuItem disabled>{secrets.error ? "The secrets could not be read" : "Loading…"}</DropdownMenuItem>
          ) : list.length === 0 ? (
            <DropdownMenuItem disabled>No secrets yet</DropdownMenuItem>
          ) : (
            list.map((s) => (
              <DropdownMenuItem key={s.name} onSelect={() => onPick(secretReference(s.name))}>
                <span className="truncate font-mono text-xs">{s.name}</span>
                {used.has(s.name) && <span className="text-small text-muted-foreground">in use here</span>}
                {!s.has_value && <span className="text-small text-attention-foreground">no value</span>}
              </DropdownMenuItem>
            ))
          )}
          <DropdownMenuSeparator />
          <DropdownMenuItem onSelect={() => setCreating(true)}>
            <PlusIcon /> New secret…
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      {creating && (
        <NewSecretDialog
          label={label}
          taken={new Set(list.map((s) => s.name))}
          onClose={() => setCreating(false)}
          onStored={(name) => {
            setCreating(false);
            onPick(secretReference(name));
          }}
        />
      )}
    </>
  );
}

/** Stores a new secret over the form, then puts its reference into the field. */
export function NewSecretDialog({ label, taken, onClose, onStored }: { label: string; taken: Set<string>; onClose: () => void; onStored: (name: string) => void }) {
  const qc = useQueryClient();
  const [name, setName] = React.useState("");
  const [value, setValue] = React.useState("");
  const [tried, setTried] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [failed, setFailed] = React.useState<string | null>(null);
  const problems = {
    name: !SECRET_NAME.test(name)
      ? "Use 1 to 64 lower-case letters, digits, hyphens or underscores."
      : taken.has(name)
        ? "A secret of this name exists: pick it from the list, or replace its value on the Secrets page."
        : null,
    value: value === "" ? "Enter the value." : null,
  };
  const store = async (e: React.SubmitEvent) => {
    // The dialog renders outside the provider's form, but its events still reach it through React.
    e.preventDefault();
    e.stopPropagation();
    setTried(true);
    if (problems.name || problems.value) return;
    setBusy(true);
    setFailed(null);
    try {
      await unwrap(client.PUT("/api/ui/v1/secrets/{name}", { params: { path: { name } }, body: { value } }));
      await Promise.all([qc.invalidateQueries({ queryKey: qk.secrets }), qc.invalidateQueries({ queryKey: qk.issues })]);
      onStored(name);
    } catch (err) {
      setFailed(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent onClick={(e) => e.stopPropagation()}>
        <DialogHeader>
          <DialogTitle>New secret</DialogTitle>
          <DialogDescription>
            Stored in Picket and used for {label}. The value cannot be read back once it is stored; what is filled in on the form stays as it is.
          </DialogDescription>
        </DialogHeader>
        <form className="space-y-4" noValidate onSubmit={(e) => void store(e)} aria-label="New secret">
          <Field label="Name" help="Lower-case letters, digits, hyphens and underscores, up to 64." error={tried ? problems.name : null} required>
            {(c) => <Input {...c} className="font-mono" autoComplete="off" spellCheck={false} value={name} onChange={(e) => setName(e.target.value.trim())} />}
          </Field>
          <Field label="Value" help="It cannot be read back once it is stored." error={tried ? problems.value : null} required>
            {(c) => <Input {...c} type="password" autoComplete="new-password" value={value} onChange={(e) => setValue(e.target.value)} />}
          </Field>
          {failed && (
            <p role="alert" className="text-small text-critical-foreground">
              It was not stored: {failed}
            </p>
          )}
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" disabled={busy}>
              Store and use
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

const pick = (p: SecretPickerProps) => <SecretPicker {...p} />;

/** Shows the secret picker beside the secret fields of the forms inside. */
export function WithSecretPicker({ children }: { children: React.ReactNode }) {
  return <SecretPickerContext.Provider value={pick}>{children}</SecretPickerContext.Provider>;
}
