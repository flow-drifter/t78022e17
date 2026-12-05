// Fields that take a stored secret (#122), one pair used everywhere a setting does: a field that
// always takes a secret (a password, a token, a credential header) shows the chosen secret with
// Change; a field that takes text or a secret (a proxy username, a plain header) is a text box
// with "Use a secret". Both choose in the same searchable dialog, which also stores a new secret.
// The reference a setting stores is made here (`lib/secret-refs`): the syntax is never shown.
import * as React from "react";
import { CheckIcon, LockIcon, PlusIcon } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { qk, useEntities, useSecrets } from "@/api/queries";
import type { ControlProps } from "@/components/patterns/field";
import { Field } from "@/components/patterns/field";
import { ErrorState } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { Mono } from "@/components/patterns/text";
import { SecretControlContext, type SecretControlProps } from "@/components/schema-form/schema-form";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { SECRET_NAME, schemedReference, schemedSecretOf, secretNameOf, secretReference, secretUsers } from "@/lib/secret-refs";
import { cn } from "@/lib/utils";

/** How many places use each secret, read as the Secrets page reads it; null until the providers and proxies are read. */
export function useSecretUses(): Map<string, number> | null {
  const feeds = useEntities("feed-providers");
  const lookups = useEntities("lookup-providers");
  const proxies = useEntities("proxies");
  return React.useMemo(() => {
    if (!feeds.data || !lookups.data || !proxies.data) return null;
    return new Map([...secretUsers(feeds.data, lookups.data, proxies.data)].map(([n, users]) => [n, users.length]));
  }, [feeds.data, lookups.data, proxies.data]);
}

function usesWords(n: number): string {
  if (n === 0) return "Not used yet";
  return n === 1 ? "Used in 1 place" : `Used in ${n} places`;
}

/** What is wrong with a new secret's name: core's rule, or a name already stored. */
function nameProblem(name: string, taken: Set<string>): string | null {
  if (!SECRET_NAME.test(name)) return "Use 1 to 64 lower-case letters, digits, hyphens or underscores.";
  return taken.has(name) ? "A secret of this name is stored: choose it from the list instead." : null;
}

/** A dialog on a wide screen, a sheet the screen's full height on a narrow one, its list taking the room left. */
const SHEET =
  "max-h-[calc(100dvh-2rem)] max-sm:inset-0 max-sm:top-0 max-sm:left-0 max-sm:flex max-sm:h-dvh max-sm:max-h-none max-sm:w-full max-sm:max-w-none max-sm:translate-x-0 max-sm:translate-y-0 max-sm:flex-col max-sm:rounded-none max-sm:border-0 max-sm:p-4";

/**
 * Choosing a secret for one field: a search box, the stored secrets (each with whether it has a
 * value and how many places use it), "No secret" for a field that may be empty, and a new secret
 * stored in place, which is then the one chosen. Values are written, never read back.
 */
export function SecretPickerDialog({ label, value, optional, onChoose, onClose }: { label: string; value: string | null; optional?: boolean; onChoose: (name: string | null) => void; onClose: () => void }) {
  const secrets = useSecrets();
  const uses = useSecretUses();
  const [query, setQuery] = React.useState("");
  const [creating, setCreating] = React.useState(false);
  const term = query.trim().toLowerCase();
  const all = [...(secrets.data ?? [])].sort((a, b) => a.name.localeCompare(b.name));
  // The chosen one first, so it is in view among many; the rest by name.
  const matches = all.filter((s) => s.name.toLowerCase().includes(term)).sort((a, b) => Number(b.name === value) - Number(a.name === value));
  const showNone = !!optional && "no secret".includes(term);
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      {/* The dialog renders outside the form it serves, but its events still reach that form through React. */}
      <DialogContent className={SHEET} onClick={(e) => e.stopPropagation()} data-slot="secret-picker">
        <DialogHeader>
          <DialogTitle>{creating ? "New secret" : "Choose a secret"}</DialogTitle>
          <DialogDescription>
            For {label}. {creating ? "Its value is stored in Picket and cannot be read back; saving it chooses it here." : "A secret's value is stored in Picket and never shown again."}
          </DialogDescription>
        </DialogHeader>
        {creating ? (
          <NewSecretForm taken={new Set(all.map((s) => s.name))} suggest={SECRET_NAME.test(term) ? term : ""} onCancel={() => setCreating(false)} onStored={(name) => onChoose(name)} />
        ) : (
          <>
            <Input autoFocus aria-label="Search secrets" placeholder="Search secrets by name" value={query} onChange={(e) => setQuery(e.target.value)} autoComplete="off" spellCheck={false} />
            <ul aria-label="Secrets" className="min-h-0 space-y-1 overflow-y-auto sm:max-h-80 max-sm:flex-1">
              {showNone && (
                <li>
                  <Button type="button" variant="ghost" className="h-auto w-full justify-between gap-3 py-2 text-left whitespace-normal" onClick={() => onChoose(null)}>
                    <span className="min-w-0">
                      <span className="block font-medium">No secret</span>
                      <span className="block text-small text-muted-foreground">Leave {label} empty.</span>
                    </span>
                    {value === null && <CheckIcon aria-label="chosen" />}
                  </Button>
                </li>
              )}
              {matches.map((s) => {
                const n = uses?.get(s.name) ?? (uses ? 0 : null);
                return (
                  <li key={s.name}>
                    <Button type="button" variant="ghost" className="h-auto w-full justify-between gap-3 py-2 text-left whitespace-normal" onClick={() => onChoose(s.name)} data-slot="secret-option">
                      <span className="min-w-0">
                        <span className="flex items-center gap-1.5 font-medium">
                          <LockIcon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden />
                          <Mono>{s.name}</Mono>
                        </span>
                        <span className="flex flex-wrap items-center gap-x-2 text-small text-muted-foreground">
                          {n !== null && <span>{usesWords(n)}</span>}
                          {!s.has_value && <StatusText tone="attention">No value</StatusText>}
                        </span>
                      </span>
                      {value === s.name && <CheckIcon aria-label="chosen" />}
                    </Button>
                  </li>
                );
              })}
            </ul>
            {secrets.isPending && <output className="text-small text-muted-foreground">Reading the secrets…</output>}
            {secrets.error ? <ErrorState error={secrets.error} onRetry={() => void secrets.refetch()} /> : null}
            {secrets.data && matches.length === 0 && !showNone && <p className="text-small text-muted-foreground">{all.length === 0 ? "No secret is stored yet." : "No secret matches."}</p>}
            {/* Without the list, a new name could replace a stored secret of that name. */}
            <Button type="button" variant="outline" disabled={!secrets.isSuccess} onClick={() => setCreating(true)}>
              <PlusIcon /> New secret
            </Button>
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}

/** A new secret, stored from the picker: a name and a value written once. Storing it chooses it. */
function NewSecretForm({ taken, suggest, onCancel, onStored }: { taken: Set<string>; suggest: string; onCancel: () => void; onStored: (name: string) => void }) {
  const qc = useQueryClient();
  const [name, setName] = React.useState(suggest);
  const [value, setValue] = React.useState("");
  const [tried, setTried] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [failed, setFailed] = React.useState<string | null>(null);
  const problems = {
    name: nameProblem(name, taken),
    value: value === "" ? "Enter the value." : null,
  };
  const store = async (e: React.SubmitEvent) => {
    // Not the form the picker serves: this form's submit stops here.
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
    <form className="space-y-4" noValidate onSubmit={(e) => void store(e)} aria-label="New secret">
      <Field label="Name" help="Lower-case letters, digits, hyphens and underscores, up to 64." error={tried ? problems.name : null} required>
        {(c) => <Input {...c} autoFocus className="font-mono" autoComplete="off" spellCheck={false} value={name} onChange={(e) => setName(e.target.value.trim())} />}
      </Field>
      <Field label="Value" help="Written once: it cannot be read back once it is stored." error={tried ? problems.value : null} required>
        {(c) => <Input {...c} type="password" autoComplete="new-password" value={value} onChange={(e) => setValue(e.target.value)} />}
      </Field>
      {failed && (
        <p role="alert" className="text-small text-critical-foreground">
          It was not stored: {failed}
        </p>
      )}
      <div className="flex flex-wrap justify-end gap-2">
        {/* Not while storing: the stored secret is then chosen, which a later choice would lose. */}
        <Button type="button" variant="ghost" onClick={onCancel} disabled={busy}>
          Back to the list
        </Button>
        <Button type="submit" disabled={busy}>
          Store and choose
        </Button>
      </div>
    </form>
  );
}

interface ShownProps {
  id: string;
  name: string;
  label: string;
  disabled?: boolean;
  /** The control's own props, on Change (its label points at it). */
  control: ControlProps;
  onChange: () => void;
  children?: React.ReactNode;
}

/** The chosen secret, read-only, with Change (and what else the field offers beside it). */
function ChosenSecret({ id, name, label, disabled, control, onChange, children }: ShownProps) {
  return (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1" data-slot="chosen-secret">
      <span id={`${id}-secret`} className="inline-flex min-h-9 max-w-full min-w-0 items-center gap-1.5 rounded-md border bg-muted/40 px-3 py-1 text-body">
        <LockIcon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden />
        <Mono>{name}</Mono>
      </span>
      <Button {...control} aria-describedby={[`${id}-secret`, control["aria-describedby"]].filter(Boolean).join(" ")} aria-label={`Change the secret for ${label}`} type="button" variant="outline" size="sm" disabled={disabled} onClick={onChange}>
        Change
      </Button>
      {children}
    </div>
  );
}

/** What the chosen secret's state calls for: none stored under its name, or no value yet. */
function SecretState({ name }: { name: string | null }) {
  const secrets = useSecrets();
  if (!name || !secrets.data) return null;
  const s = secrets.data.find((x) => x.name === name);
  if (!s) return <StatusText tone="critical">No secret named {name} is stored: choose another one, or store it on the Secrets page.</StatusText>;
  if (!s.has_value) return <StatusText tone="attention">This secret has no value yet: set it on the Secrets page.</StatusText>;
  return null;
}

export interface SecretFieldProps {
  /** The field's control props: its label points at the button that chooses. */
  control: ControlProps;
  /** The field's name, said in the dialog and in the buttons' names. */
  label: string;
  /** What the setting stores: a reference to a secret, or nothing. */
  value: string | null | undefined;
  /** The reference to store, or null for none. */
  onChange: (reference: string | null) => void;
  /** The field may be empty: "No secret" in the dialog, and Remove. */
  optional?: boolean;
  disabled?: boolean;
  /** Why the field takes a secret, under it. */
  note?: React.ReactNode;
  /** A credential header: a scheme word (`Bearer`, `Basic`) may come before the secret. */
  scheme?: boolean;
}

/** A credential header's scheme as typed: empty, or one word core's header takes before the secret. */
const isSchemeWord = (w: string) => w.trim() === "" || /^[A-Za-z][A-Za-z0-9._-]{0,31}$/.test(w.trim());

/** A field that always takes a stored secret: the chosen one with Change (and Remove when it may be empty), or "Choose a secret…". */
export function SecretField({ control, label, value, onChange, optional, disabled, note, scheme }: SecretFieldProps) {
  const [open, setOpen] = React.useState(false);
  const schemed = scheme ? schemedSecretOf(value) : null;
  const name = schemed?.name ?? secretNameOf(value);
  const [word, setWord] = React.useState(schemed?.scheme ?? "");
  // A value changed from outside (Reset, a reload) brings its scheme with it.
  const [seen, setSeen] = React.useState(value);
  if (value !== seen) {
    setSeen(value);
    if (schemed && schemed.scheme !== word.trim()) setWord(schemed.scheme);
  }
  // The secret chosen, kept while the scheme being typed isn't a valid word yet, so fixing the
  // scheme restores the header instead of leaving it half-written.
  const [chosen, setChosen] = React.useState(name);
  if (name !== null && name !== chosen) setChosen(name);
  const schemeOk = !scheme || isSchemeWord(word);
  const store = (w: string, n: string | null) => {
    if (n === null) {
      onChange(null);
      return;
    }
    const prefix = scheme ? w : "";
    onChange(schemedReference(prefix, n));
  };
  // Text a setting holds that is not one reference (written before this field, or by hand in an import).
  const other = name === null && typeof value === "string" && value.trim() !== "";
  return (
    <div className="space-y-1" data-slot="secret-field">
      {scheme && (
        <Input
          aria-label={`${label} scheme`}
          className="w-full sm:w-40"
          placeholder="Scheme, e.g. Bearer"
          value={word}
          disabled={disabled}
          maxLength={32}
          onChange={(e) => {
            setWord(e.target.value);
            const n = name ?? chosen;
            if (n && isSchemeWord(e.target.value)) store(e.target.value, n);
          }}
        />
      )}
      {!schemeOk && <StatusText tone="attention">A scheme is one word of letters, digits, dots, hyphens or underscores (e.g. Bearer).</StatusText>}
      {name ? (
        <ChosenSecret id={control.id} name={name} label={label} disabled={disabled} control={control} onChange={() => setOpen(true)}>
          {optional && (
            <Button type="button" variant="link" size="sm" className="h-auto px-1 py-0.5" disabled={disabled} aria-label={`Remove the secret from ${label}`} onClick={() => onChange(null)}>
              Remove
            </Button>
          )}
        </ChosenSecret>
      ) : (
        <Button {...control} aria-label={`Choose a secret for ${label}`} type="button" variant="outline" className="w-full justify-start font-normal text-muted-foreground sm:w-80" disabled={disabled} onClick={() => setOpen(true)}>
          <LockIcon aria-hidden /> Choose a secret…
        </Button>
      )}
      <SecretState name={name} />
      {other && <StatusText tone="attention">It holds text that is not a stored secret: choose a secret to replace it.</StatusText>}
      {note && <p className="text-small text-muted-foreground">{note}</p>}
      {open && (
        <SecretPickerDialog
          label={label}
          value={name}
          optional={optional}
          onClose={() => setOpen(false)}
          onChoose={(n) => {
            store(word, n);
            setOpen(false);
          }}
        />
      )}
    </div>
  );
}

export interface TextOrSecretFieldProps extends SecretFieldProps {
  placeholder?: string;
  maxLength?: number;
  className?: string;
  /** The value is typed text even where it reads as a reference (a stored literal left as it was). */
  literal?: boolean;
}

/**
 * A field that takes typed text or a stored secret: a text box with "Use a secret", or, once a
 * secret is chosen, the secret with Change and "Type a value instead".
 */
export function TextOrSecretField({ control, label, value, onChange, optional, disabled, note, placeholder, maxLength, className, literal }: TextOrSecretFieldProps) {
  const [open, setOpen] = React.useState(false);
  const name = literal ? null : secretNameOf(value);
  return (
    <div className="space-y-1" data-slot="text-or-secret-field">
      {name ? (
        <ChosenSecret id={control.id} name={name} label={label} disabled={disabled} control={control} onChange={() => setOpen(true)}>
          <Button type="button" variant="link" size="sm" className="h-auto px-1 py-0.5" disabled={disabled} onClick={() => onChange("")}>
            Type a value instead
          </Button>
        </ChosenSecret>
      ) : (
        <div className={cn("flex items-center gap-2", className)}>
          <Input {...control} className="min-w-0 flex-1" value={value ?? ""} disabled={disabled} placeholder={placeholder} maxLength={maxLength} autoComplete="off" spellCheck={false} onChange={(e) => onChange(e.target.value)} />
          <Button type="button" variant="outline" size="sm" className="h-9 shrink-0" disabled={disabled} aria-label={`Use a secret for ${label}`} onClick={() => setOpen(true)}>
            <LockIcon aria-hidden /> Use a secret
          </Button>
        </div>
      )}
      <SecretState name={name} />
      {note && <p className="text-small text-muted-foreground">{note}</p>}
      {open && (
        <SecretPickerDialog
          label={label}
          value={name}
          optional={optional}
          onClose={() => setOpen(false)}
          onChoose={(n) => {
            onChange(n === null ? null : secretReference(n));
            setOpen(false);
          }}
        />
      )}
    </div>
  );
}

/** A schema form's secret field (`SecretControlContext`): the field kind its schema calls for. */
function schemaSecretControl(p: SecretControlProps) {
  const control: ControlProps = { id: p.id };
  if (p.describedBy) control["aria-describedby"] = p.describedBy;
  if (p.invalid) control["aria-invalid"] = true;
  const common = { control, label: p.label, value: p.value, onChange: p.onChange, optional: p.optional, disabled: p.disabled, note: p.note };
  return p.kind === "secret" ? <SecretField {...common} scheme={p.scheme} /> : <TextOrSecretField {...common} placeholder={p.placeholder} maxLength={p.maxLength} />;
}

/** Shows the secret fields in the schema forms inside (a form without it shows plain text boxes). */
export function WithSecretFields({ children }: { children: React.ReactNode }) {
  return <SecretControlContext.Provider value={schemaSecretControl}>{children}</SecretControlContext.Provider>;
}
