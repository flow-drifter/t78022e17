import type { SecretView } from "@/api/types";
import { schemedReference, schemedSecretOf } from "@/lib/secret-refs";
import { escapeControl } from "@/lib/text";
import type { SecretPicker } from "../../console/plugin-form";
import { Choice, type Dependency } from "../../console/primitives";
import { asString } from "./helpers";
import { buildSecretOptions } from "./references";

const AUTH_SCHEME_OPTIONS = [
  { value: "", label: "Raw (no prefix)" },
  { value: "Bearer", label: "Bearer" },
  { value: "Basic", label: "Basic" },
  { value: "Token", label: "Token" },
] as const;

function schemeOptionsFor(activeScheme: string): { value: string; label: string }[] {
  const base: { value: string; label: string }[] = AUTH_SCHEME_OPTIONS.map((o) => ({ value: o.value, label: o.label }));
  if (activeScheme && !base.some((o) => o.value === activeScheme)) {
    base.push({ value: activeScheme, label: escapeControl(activeScheme) });
  }
  return base;
}

/** Chooses a secret, with the scheme that goes before it where there is one. */
export function CredentialSelect({
  label,
  schemeLabel,
  raw,
  rememberedScheme,
  optional,
  original,
  secrets,
  secretsConfirmed,
  onChangeValue,
  onChangeScheme,
  onOpenNested,
}: Readonly<{
  label: string;
  schemeLabel?: string;
  raw: string;
  rememberedScheme: string;
  optional: boolean;
  original?: unknown;
  secrets: readonly SecretView[] | undefined;
  secretsConfirmed: boolean;
  onChangeValue: (value: string, scheme: string) => void;
  onChangeScheme?: (scheme: string, nextValue: string) => void;
  onOpenNested?: (request: Dependency) => void;
}>) {
  const current = schemedSecretOf(raw);
  const name = current?.name ?? "";
  const savedRef = schemedSecretOf(original);
  const activeScheme = current ? current.scheme : rememberedScheme || savedRef?.scheme || "";
  const isCompound = Boolean(raw && !current);
  const options = buildSecretOptions(secrets, [name], optional ? "None" : "Choose a secret", secretsConfirmed);
  // Compound references can be kept verbatim or replaced, never rendered as text.
  if (isCompound) options.push({ value: "*", label: "Keep existing reference" });

  function selectSecret(value: string) {
    if (value === "*") {
      onChangeValue(raw, activeScheme);
      return;
    }
    if (!value) {
      onChangeValue("", activeScheme);
      return;
    }
    if (value === savedRef?.name && activeScheme === savedRef.scheme) {
      onChangeValue(asString(original), activeScheme);
      return;
    }
    onChangeValue(schemedReference(activeScheme, value), activeScheme);
  }

  return (
    <>
      {schemeLabel && !isCompound && onChangeScheme && (
        <Choice
          label={schemeLabel}
          value={activeScheme}
          options={schemeOptionsFor(activeScheme)}
          onChange={(nextScheme) => {
            const nextValue = name ? schemedReference(nextScheme, name) : "";
            onChangeScheme(nextScheme, nextValue);
          }}
        />
      )}
      <Choice
        label={label}
        value={isCompound ? "*" : name}
        options={options}
        create={onOpenNested ? { page: "secrets", open: onOpenNested } : undefined}
        onChange={selectSecret}
      />
    </>
  );
}

/** The choice of a secret in the settings of a plugin's module. */
export function pluginSecretPicker(
  secrets: readonly SecretView[] | undefined,
  secretsConfirmed: boolean,
  onOpenNested: ((request: Dependency) => void) | undefined,
): SecretPicker {
  return ({ label, value, optional, onChange }) => (
    <CredentialSelect
      label={label}
      raw={value}
      rememberedScheme=""
      optional={optional}
      secrets={secrets}
      secretsConfirmed={secretsConfirmed}
      onChangeValue={onChange}
      onOpenNested={onOpenNested}
    />
  );
}
