import { CopyValue } from "./copy";
import { icons } from "./icons";
import type { DetailProps } from "./inventory";
import { purpose } from "./model";
import { Choice } from "./shared";

export function IdsIntegration({ data, id, go }: Pick<DetailProps, "data" | "go"> & { id?: string }) {
  const bundles = data.bundles.filter((b) => b.rulesUrl);
  const selected = id ? bundles.find((b) => b.id === id) : bundles[0];
  return (
    <div className="browser-integration">
      <section>
        <h2>
          <icons.ids size={16} /> Suricata rules
        </h2>
        {bundles.length ? (
          <>
            <div className="browser-controls">
              <Choice
                label="Bundle"
                value={selected?.id ?? ""}
                inherited="Select a bundle"
                options={bundles.map((b) => ({ value: b.id, label: b.name + " · " + purpose(b.purpose) }))}
                onChange={(next) => go("ids", next)}
              />
            </div>
            {selected?.rulesUrl && (
              <div className="suricata-download subscription">
                <strong>Original signatures</strong>
                <p>Rules supplied directly by this bundle’s Suricata feeds.</p>
                <CopyValue key={selected.id} value={selected.rulesUrl} label="Copy Suricata rules URL" />
              </div>
            )}
            {!selected && <p>This bundle is unavailable. Select another bundle.</p>}
          </>
        ) : (
          <p>Add a Suricata feed to a bundle to publish its rules file.</p>
        )}
      </section>
    </div>
  );
}
