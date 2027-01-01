import type { BundleDef } from "../src/api/schema";
import { ignoreBundleOf } from "../src/features/bundles/picket";
import { escapeControl } from "../src/lib/text";
import { Choice, InheritedField } from "./primitives";

/** No bundle's ID begins like this. */
const NONE = "$none";

/** Which ignore bundle a block bundle uses. Null is Picket's default. */
export function IgnoreBundleField({
  value,
  bundles,
  edited,
  onChange,
}: Readonly<{
  value: BundleDef["ignore"];
  bundles: readonly BundleDef[];
  edited?: boolean;
  onChange: (next: NonNullable<BundleDef["ignore"]> | null) => void;
}>) {
  const options = bundles.flatMap(({ id, name, purpose }) =>
    purpose === "ignore" && id ? [{ value: id, label: escapeControl(name || id) }] : [],
  );
  return (
    <InheritedField
      label="Ignore bundle"
      help="Rules for exactly these names, addresses and ranges are left out of the feeds that come from a provider, as if their lists didn't have them. Your own rules always count. IDS signatures aren't affected."
      baseline={options.find((o) => o.value === ignoreBundleOf({}))?.label}
      reset={value ? () => onChange(null) : undefined}
    >
      <Choice
        label="Ignore bundle"
        value={ignoreBundleOf({ ignore: value }) ?? NONE}
        edited={edited}
        options={[...options, { value: NONE, label: "None" }]}
        onChange={(id) => onChange({ bundle: id === NONE ? null : id })}
      />
    </InheritedField>
  );
}
