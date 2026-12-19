import { escapeControl } from "@/lib/text";
import type { Go } from "../../console/routes";

export { shouldSelectLiveRow } from "./helpers";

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
