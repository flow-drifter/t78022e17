import type { ReactNode } from "react";
import { Brand } from "../../console/art";

const rows = {
  text: ["value"],
  panel: ["first", "second", "third"],
  fields: ["first", "second", "third"],
  list: ["first", "second", "third", "fourth", "fifth", "sixth"],
};

export function Loading({
  layout = "panel",
  children,
  "data-settings-loading": settingsLoading,
}: Readonly<{ layout?: keyof typeof rows; children: ReactNode; "data-settings-loading"?: "true" }>) {
  return (
    <output className={`loading loading-${layout}`} data-settings-loading={settingsLoading}>
      <span className="sr">{children}</span>
      {rows[layout].map((slot) => (
        <span className="loading-row" key={slot} aria-hidden="true">
          <span className="placeholder" />
          {layout === "list" && <span className="placeholder" />}
          {layout !== "text" && <span className="placeholder" />}
        </span>
      ))}
    </output>
  );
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
        {rows.list.map((slot) => <span className="placeholder" key={slot} />)}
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
