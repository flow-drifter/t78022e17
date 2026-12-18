import { useEffect, useState } from "react";
import { Check, Copy } from "lucide-react";
import { escapeControl } from "../src/lib/text";

export function CopyValue({ value, label }: { value: string; label: string }) {
  const [feedback, setFeedback] = useState<{ message: string }>();
  useEffect(() => {
    if (!feedback) return;
    const timer = window.setTimeout(() => setFeedback(undefined), 4000);
    return () => window.clearTimeout(timer);
  }, [feedback]);

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setFeedback({ message: "Copied" });
    } catch {
      setFeedback({ message: "The browser did not allow copying: select the text instead." });
    }
  }

  return (
    <span>
      <code>{escapeControl(value)}</code>
      <button type="button" aria-label={label} onClick={() => void copy()}>
        {feedback?.message === "Copied" ? <Check /> : <Copy />}
      </button>
      <span role="status">{feedback?.message}</span>
    </span>
  );
}
