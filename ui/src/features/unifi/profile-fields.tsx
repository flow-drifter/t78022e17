// The one look of "which profile, and which more by name": a network's page and a client's or
// UniFi device's use it, so what they have in common reads the same.
import type { ReactNode } from "react";
import { useEntities } from "@/api/queries";
import { Field } from "@/components/patterns/field";
import { IdSelect } from "@/components/patterns/select";
import { SafeText } from "@/components/patterns/text";

/** The profiles there are, by ID, with the name to show. */
export function useProfileOptions() {
  const profiles = useEntities("profiles");
  return {
    error: profiles.error,
    options: (profiles.data ?? []).flatMap((p) => p.id ? [{ id: p.id, name: p.name || p.id }] : []),
  };
}

/** The profile of plain DNS. `none`: what having no profile of its own means here. */
export function OwnProfile({ value, onChange, options, none, help, nullable = true }: Readonly<{
  value: string | null; onChange: (id: string | null) => void; options: { id: string; name: string }[]; none: string; help: ReactNode; nullable?: boolean;
}>) {
  return <Field className="max-w-none sm:grid-cols-[1fr_minmax(12rem,35%)] sm:items-center sm:gap-x-6 sm:[&>div]:block sm:[&_p]:mt-1" label="Profile" help={help}>
    {(control) => <IdSelect {...control} nullable={nullable} noneLabel={none} value={value}
      options={options.map((p) => ({ value: p.id, label: p.name }))} onChange={onChange} />}
  </Field>;
}

/** The profiles that may be asked for by name besides. */
export function AdditionalProfiles({ options, onChange, children }: Readonly<{
  options: { id: string; name: string; checked: boolean; disabled?: boolean; note?: string }[];
  onChange: (id: string, checked: boolean) => void;
  children?: ReactNode;
}>) {
  return <fieldset className="space-y-3 border-t pt-3">
    <h3 className="font-semibold">Additional DoH and DoT profiles</h3>
    <p className="text-small text-muted-foreground">Browsers and apps may request these profiles by name.</p>
    <div className="flex flex-wrap gap-2">
      {options.map(({ id, name, checked, disabled, note }) =>
        <label key={id} className="inline-flex min-w-0 items-center gap-2 rounded-md border px-3 py-2 text-small has-checked:border-primary/50 has-checked:bg-accent/40">
          <input type="checkbox" className="size-4 shrink-0 accent-primary" checked={checked} disabled={disabled}
            onChange={(e) => onChange(id, e.target.checked)} />
          <SafeText>{name}</SafeText>
          {note && <span className="text-attention-foreground">{note}</span>}
        </label>)}
    </div>
    {children}
  </fieldset>;
}
