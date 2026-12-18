import { CopyValue } from "./copy";
import { icons } from "./icons";
import type { DetailProps } from "./inventory";
import { purpose } from "./model";
import { Choice, Toggle } from "./shared";

export function IdsIntegration({ data, id, go, demo, changed }: Pick<DetailProps, "data" | "go" | "demo" | "changed"> & { id?: string }) {
  const bundles = data.bundles.filter((b) => b.suricata_rules !== undefined || b.rulesUrl);
  const selected = id ? bundles.find((b) => b.id === id) : bundles[0];
  return (
    <div className="browser-integration">
      <section>
        <h2>
          <icons.ids /> Suricata rules
        </h2>
        {bundles.length ? (
          <>
            <div className="browser-controls">
              <Choice
                label="Bundle"
                value={selected?.id ?? ""}
                inherited="Select a bundle"
                options={bundles.map((b) => [b.id, b.name + " · " + purpose(b.purpose)])}
                onChange={(next) => go("ids", next)}
              />
            </div>
            {selected?.suricata_rules !== undefined && (
              <div className="suricata-download">
                <Toggle
                  label="Generate rules from domains and IPs"
                  help="Publish a ruleset and its datasets for Suricata 8.0.7 or later. Only supported domain and IP matches are included. Original signatures are published separately."
                  value={selected.suricata_rules}
                  onChange={(enabled) => {
                    demo.editBundle(selected.id, selected.name, { suricata_rules: enabled });
                    changed("Changes saved");
                  }}
                />
                <p>{selected.purpose === "allow"
                  ? "Suppress matching Picket alerts without affecting other IDS rules."
                  : "Raise alerts for matching traffic in Suricata 8.0.7 or later."}</p>
                {selected.suricataPending && <p role="status" className="blue">Building the first archive…</p>}
                {selected.archiveUrl && (
                  <div className="subscription">
                    <CopyValue key={selected.id} value={selected.archiveUrl} label="Copy Suricata archive URL" />
                  </div>
                )}
              </div>
            )}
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
          <p>Create a Block or Allow bundle, or add a Suricata feed to an IDS bundle.</p>
        )}
      </section>
    </div>
  );
}
