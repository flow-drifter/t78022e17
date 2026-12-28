import type { ReactNode } from "react";
import { Brand } from "../../console/art";
import { Identity, Panels, Section, settingCaption, type FactRow, type PanelItem } from "../../console/primitives";
import type { SelectTab } from "../../console/routes";

const ROWS = { text: 1, panel: 3, fields: 3, list: 6 };
const slots = (count: number) => Array.from({ length: count }, (_, slot) => slot);

export function Loading({
  layout = "panel",
  rows = ROWS[layout],
  children,
  "data-settings-loading": settingsLoading,
}: Readonly<{ layout?: keyof typeof ROWS; rows?: number; children: ReactNode; "data-settings-loading"?: "true" }>) {
  return (
    <output className={`loading loading-${layout}`} data-settings-loading={settingsLoading}>
      <span className="sr">{children}</span>
      <LoadingRows layout={layout} rows={rows} />
    </output>
  );
}

function LoadingRows({ layout, rows }: Readonly<{ layout: keyof typeof ROWS; rows: number }>) {
  return slots(rows).map((slot) => (
    <span className="loading-row" key={slot} aria-hidden="true">
      <span className="placeholder" />
      {layout === "list" && <span className="placeholder" />}
      {layout !== "text" && <span className="placeholder" />}
    </span>
  ));
}

export type LoadingField = Readonly<{ label: string; description?: string; control?: "choice" | "switch" }>;

/** The rows of a form whose values still load: their real labels, and the shape of each control. */
export function LoadingFields({ fields, children }: Readonly<{ fields: readonly LoadingField[]; children: ReactNode }>) {
  return (
    <>
      <output className="sr">{children}</output>
      {fields.map(({ label, description, control = "input" }) => (
        <div className="inherited-field edge-field" key={label}>
          <div className="field-source">
            <span>{settingCaption(label).text}</span>
            {description && <small className="field-description">{description}</small>}
            <span className="field-status" aria-hidden="true"><small className="placeholder">&nbsp;</small></span>
          </div>
          <span className={`placeholder ${control}`} aria-hidden="true" />
        </div>
      ))}
    </>
  );
}

/** A settings form's cards while its values load: their real headings, and a shape for each field. */
export function LoadingCards({
  cards,
  children,
}: Readonly<{ cards: readonly (readonly [title: string, fields: number])[]; children: ReactNode }>) {
  return (
    <div data-settings-loading="true">
      <output className="sr">{children}</output>
      {cards.map(([title, fields]) => (
        <Section title={title} key={title}>
          <LoadingRows layout="fields" rows={fields} />
        </Section>
      ))}
    </div>
  );
}

/** An inspector whose record still loads. Its tabs are already known. */
export function LoadingPanels({
  tabs,
  tab,
  setTab,
  children,
}: Readonly<{ tabs: readonly PanelItem["label"][]; tab: string; setTab: SelectTab; children: ReactNode }>) {
  const shown = tabs.find((label) => label === tab) ?? tabs[0];
  const content = (label: PanelItem["label"]) => {
    if (label !== shown) return null;
    const settings = label === "Settings";
    return (
      <>
        {label === "Overview" && (
          <div aria-hidden="true">
            <Identity icon={<span className="placeholder" />} title={<span className="placeholder">&nbsp;</span>}>
              <span className="placeholder">&nbsp;</span>
            </Identity>
          </div>
        )}
        <section className="section">
          <Loading layout={settings ? "fields" : "panel"} rows={6} data-settings-loading={settings ? "true" : undefined}>
            {children}
          </Loading>
        </section>
      </>
    );
  };
  return <Panels tab={tab} setTab={setTab} items={tabs.map((label) => ({ label, content: content(label) }))} />;
}

/** The facts of a card whose values still load. */
export function loadingFacts(labels: readonly string[]): FactRow[] {
  return labels.map((label) => ({ label, value: <Loading layout="text">Loading {label}…</Loading> }));
}

export function ListCount({ pending, children }: Readonly<{ pending: boolean; children: ReactNode }>) {
  return pending ? <Loading layout="text">Loading result count…</Loading> : <output>{children}</output>;
}

// No account, navigation targets or page content until all bootstrap reads succeed.
export function Startup({ message }: Readonly<{ message: string }>) {
  return (
    <div className="startup">
      <div className="startup-top" aria-hidden="true">
        <span className="brand"><Brand />Picket</span>
        <span className="placeholder" />
        <span className="placeholder" />
      </div>
      <div className="startup-rail" aria-hidden="true">
        {slots(ROWS.list).map((slot) => <span className="placeholder" key={slot} />)}
      </div>
      <div className="startup-body">
        <div className="startup-heading" aria-hidden="true">
          <span className="placeholder" />
          <span className="placeholder" />
        </div>
        <Loading layout="list">{message}</Loading>
      </div>
    </div>
  );
}
