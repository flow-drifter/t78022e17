import { CopyValue } from "../src/features/network/copy";
import { icons } from "./icons";
import { purpose, type Data, type Go } from "./model";
import { Choice } from "./shared";

export function IdsIntegration({ data, id, go }: { data: Data; id?: string; go: Go }) {
  const bundles = data.bundles.filter((b) => b.rulesUrl);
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
            {selected?.rulesUrl ? (
              <div className="subscription">
                <p>Example URL for your firewall. The file contains the original Suricata rules.</p>
                <CopyValue key={selected.id} value={selected.rulesUrl} label="Copy Suricata rules URL" />
              </div>
            ) : (
              <p>This bundle has no rules URL. Select another bundle.</p>
            )}
          </>
        ) : (
          <p>Add a Suricata feed to a Block, Allow or IDS bundle to publish a rules URL.</p>
        )}
      </section>
    </div>
  );
}
