import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Check, Copy } from "lucide-react";
import { escapeControlKeepLines } from "../src/lib/text";

export function CopyValue({ value, label }: Readonly<{ value: string; label: string }>) {
  const [feedback, setFeedback] = useState<{ value: string; message: string }>();
  const attempt = useRef(0);

  useLayoutEffect(() => {
    attempt.current += 1;
    setFeedback((current) => (current?.value === value ? current : undefined));
    return () => {
      attempt.current += 1;
    };
  }, [value]);

  const visible = feedback?.value === value ? feedback : undefined;

  useEffect(() => {
    if (!visible) return;
    const timer = window.setTimeout(() => setFeedback(undefined), 4000);
    return () => window.clearTimeout(timer);
  }, [visible]);

  async function copy() {
    const copiedValue = value;
    const id = ++attempt.current;
    try {
      await navigator.clipboard.writeText(copiedValue);
      if (attempt.current !== id) return;
      setFeedback({ value: copiedValue, message: "Copied" });
    } catch {
      if (attempt.current !== id) return;
      setFeedback({
        value: copiedValue,
        message: "The browser did not allow copying: select the text instead.",
      });
    }
  }

  return (
    <span>
      <code className="copy-text">{escapeControlKeepLines(value)}</code>
      <button type="button" aria-label={label} onClick={() => void copy()}>
        {visible?.message === "Copied" ? <Check /> : <Copy />}
      </button>
      <output>{visible?.message}</output>
    </span>
  );
}
