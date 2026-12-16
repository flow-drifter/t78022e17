// A trust store's form (#11, decision record 0220): its name, its id when new, whether it trusts
// Mozilla's roots too (#73), and the PEM certificates. Used on the store's own pages and, from a
// picker, to make one where it is needed.
import * as React from "react";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { Field } from "@/components/patterns/field";
import { FormSection } from "@/components/patterns/form";
import { FormShell, useFormState } from "@/components/patterns/form-shell";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { useSaveEntity } from "@/api/queries";
import type { TrustStoreDef } from "@/api/types";
import { formatTime } from "@/lib/format";
import { IdField, idProblem, useNameAndId } from "@/features/network/id-field";
import { type Certificate, addsMozilla, certificateCount, effectiveRoots, expiryOf, pemProblem, rootsWords } from "./certificates";

interface Values {
  id: string;
  name: string;
  mozilla_roots: boolean;
  pem: string;
}

export const LABELS: Record<string, string> = { id: "Id", name: "Name", mozilla_roots: "Trust Mozilla's roots too", pem: "Certificates" };

// A new store trusts Mozilla's roots too, as core's default does (#73).
const valuesOf = (t: TrustStoreDef | undefined): Values => ({ id: t?.id ?? "", name: t?.name ?? "", mozilla_roots: t ? addsMozilla(t) : true, pem: t?.pem ?? "" });

function validate(v: Values, isNew: boolean): Record<string, string> {
  const out: Record<string, string> = {};
  if (v.name.trim() === "") out.name = "Give the trust store a name: pickers list it by this.";
  if (isNew) {
    const id = idProblem(v.id);
    if (id) out.id = id;
  }
  const pem = pemProblem(v.pem, v.mozilla_roots);
  if (pem) out.pem = pem;
  return out;
}

/** How many certificate blocks pasted PEM holds (what the form says it will trust before core reads them). */
const pemBlocks = (pem: string) => (pem.match(/-----BEGIN CERTIFICATE-----/g) ?? []).length;

/** One certificate: its subject, issuer and validity, with whether it has expired or soon will. */
function CertificateLine({ c, index }: { c: Certificate; index: number }) {
  const state = expiryOf(c.not_after);
  return (
    <li className="space-y-0.5 px-3 py-2" data-slot="certificate">
      <p className="flex flex-wrap items-baseline gap-x-2">
        <span className="w-5 text-small tabular-nums text-muted-foreground">{index + 1}.</span>
        <span className="font-medium break-all">
          <SafeText>{c.subject || "(no subject)"}</SafeText>
        </span>
        {c.ca && <span className="text-small text-muted-foreground">certificate authority</span>}
      </p>
      <p className="pl-7 text-small text-muted-foreground">
        Issued by <SafeText>{c.issuer || "(no issuer)"}</SafeText>
      </p>
      <p className="flex flex-wrap items-center gap-x-2 pl-7 text-small">
        <span>Valid until {formatTime(c.not_after)}</span>
        {state === "expired" && <StatusText tone="critical">Expired: replace it. Servers it vouches for are still accepted while their own certificates are valid</StatusText>}
        {state === "soon" && <StatusText tone="attention">Expires within 30 days</StatusText>}
      </p>
    </li>
  );
}

/** The certificates core read from a saved store, in the order they were pasted. */
export function CertificateList({ store }: { store: TrustStoreDef }) {
  const certs = store.certificates ?? [];
  if (certs.length === 0 && (store.pem ?? "").trim() === "" && addsMozilla(store)) return <p className="text-small text-muted-foreground">None of its own: it trusts Mozilla&apos;s roots alone.</p>;
  if (certs.length === 0) return <p className="text-small text-attention-foreground">Core could not read these certificates: save them again to see why.</p>;
  return (
    <div className="space-y-2">
      <p className="text-small text-muted-foreground">
        {certificateCount(certs.length)}, as core read them when they were saved. It trusts {effectiveRoots(store)}.
      </p>
      <ol aria-label="Certificates" className="divide-y rounded-md border text-body">
        {certs.map((c, i) => (
          <CertificateLine key={`${c.subject}:${c.not_after}:${String(i)}`} c={c} index={i} />
        ))}
      </ol>
    </div>
  );
}

/**
 * The form. A new store is created with the id shown before saving (it follows the name until
 * typed); a saved one keeps its id. `onCancel` puts a Cancel button in the save bar (a picker's
 * dialog); `onSaved` gets the saved store.
 */
export function TrustStoreForm({ saved, onSaved, onCancel, onDirty, actions }: { saved?: TrustStoreDef; onSaved: (store: TrustStoreDef) => void; onCancel?: () => void; /** Hears whether the form holds a draft (a dialog around it asks before dropping one). */ onDirty?: (dirty: boolean) => void; actions?: React.ReactNode }) {
  const save = useSaveEntity("trust-stores");
  const guard = usePageDraftGuard();
  const start = React.useMemo(() => valuesOf(saved), [saved]);
  const form = useFormState<Values, TrustStoreDef | undefined>({
    initial: start,
    source: saved,
    validate: (v) => validate(v, !saved),
    save: async (v, { overwrite, base }) => {
      const body: TrustStoreDef = { id: saved?.id ?? v.id, name: v.name.trim(), mozilla_roots: v.mozilla_roots, pem: v.pem };
      const outcome = await save.mutateAsync(saved ? { id: saved.id, body, base: overwrite ? undefined : base } : { body });
      guard.allowNext();
      onSaved((outcome.entity as TrustStoreDef | null | undefined) ?? body);
    },
  });
  React.useEffect(() => onDirty?.(guard.dirty), [onDirty, guard.dirty]);
  const v = form.values;
  const names = useNameAndId(form.set);
  return (
    <FormShell
      form={form}
      label={saved ? "Edit trust store" : "New trust store"}
      labels={LABELS}
      saveLabel={saved ? "Save trust store" : "Create trust store"}
      guard={guard}
      actions={
        <>
          {onCancel && (
            <Button type="button" variant="outline" onClick={onCancel}>
              Cancel
            </Button>
          )}
          {actions}
        </>
      }
    >
      <FormSection title="Basics">
        <Field label="Name" required help="How pickers list the trust store, such as Home CA." {...form.field("name")}>
          {(control) => <Input {...control} value={v.name} onChange={(e) => (saved ? form.set("name", e.target.value) : names.setName(e.target.value))} autoComplete="off" className="max-w-md" />}
        </Field>
        {!saved && <IdField value={v.id} onChange={names.setId} field={form.field("id")} />}
        <Field
          label={LABELS.mozilla_roots}
          help="On: whatever uses this store trusts the public certificate authorities (Mozilla's list) and these certificates, so a private authority can be added without copying public ones. Off: these certificates are the only authorities trusted, for a server whose certificate must come from your own authority. It applies to everything that uses the store; for the other choice, make a second store."
          {...form.field("mozilla_roots")}
        >
          {(control) => <Switch {...control} checked={v.mozilla_roots} onCheckedChange={(x) => form.set("mozilla_roots", x)} />}
        </Field>
        <p className="text-small text-muted-foreground" data-slot="effective-roots">
          Trusts {rootsWords(v.mozilla_roots, pemBlocks(v.pem))}.
        </p>
        <Field
          label="Certificates"
          required={!v.mozilla_roots}
          help={`PEM certificates, each from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----: ${v.mozilla_roots ? "up to" : "1 to"} 256 of them, at most 64 KiB. ${v.mozilla_roots ? "They are trusted beside Mozilla's roots; none is fine." : "They are the only authorities trusted by whatever uses this store, in place of the public ones."} Never paste a private key: core refuses anything but certificates.`}
          {...form.field("pem")}
        >
          {(control) => <Textarea {...control} value={v.pem} onChange={(e) => form.set("pem", e.target.value)} rows={10} spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----" className="font-mono text-small" />}
        </Field>
      </FormSection>
    </FormShell>
  );
}
