import { errorMessage } from "@/api/errors";
import { Note } from "../../console/primitives";

export function ReadErrorNote({
  title,
  error,
  prefix,
  severity = "warning",
  retrying,
  onRetry,
}: Readonly<{
  title: string;
  error: unknown;
  prefix?: string;
  severity?: "warning" | "critical";
  retrying: boolean;
  onRetry: () => void;
}>) {
  const detail = errorMessage(error);
  return (
    <Note severity={severity} title={title}>
      <p>{prefix ? `${prefix}${detail}` : detail}</p>
      <div className="live-banner-actions">
        <button type="button" className="action secondary" disabled={retrying} onClick={onRetry}>
          {retrying ? "Retrying…" : "Retry"}
        </button>
      </div>
    </Note>
  );
}
