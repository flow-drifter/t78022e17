import { escapeControl } from "@/lib/text";
import { pages, type Go, type Page } from "../../console/routes";

export { shouldSelectLiveRow } from "./helpers";

export function UnavailablePage({ page, go }: Readonly<{ page: Page; go: Go }>) {
  return (
    <div className="live-scroll">
      <div className="unavailable-page">
        <h2>{pages[page]} is not connected yet</h2>
        <p>
          This section of the redesigned console is not wired to live Picket Core data yet. No demo or sample records
          are shown here.
        </p>
        <div className="row">
          <a className="action secondary" {...go.link("overview")}>
            Back to Overview
          </a>
          <a className="action secondary" {...go.link("alerts")}>
            Open Alerts
          </a>
          <a className="action secondary" {...go.link("diagnostics", "core")}>
            Core Diagnostics
          </a>
          <a className="action secondary" {...go.link("admin")}>
            Administration
          </a>
        </div>
      </div>
    </div>
  );
}

export function NotFoundPage({ path, go }: Readonly<{ path: string; go: Go }>) {
  return (
    <div className="live-scroll">
      <div className="unavailable-page">
        <h2>Unknown route</h2>
        <p>
          No live console screen matches <code>{escapeControl(path)}</code>.
        </p>
        <div className="row">
          <a className="action primary" {...go.link("overview")}>
            Go to Overview
          </a>
        </div>
      </div>
    </div>
  );
}
