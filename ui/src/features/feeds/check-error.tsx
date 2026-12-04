// A failed check's error as core stored it. When core says the check refused an HTTP feed's
// archive (`archive_refusal`), the refusal's label leads, with its explanation on hover and focus.
import { StatusBadge } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { ARCHIVE_REFUSAL } from "@/lib/terms";
import { cn } from "@/lib/utils";

export function CheckError({ error, refusal, className }: { error?: string | null; refusal?: string | null; className?: string }) {
  const term = refusal ? ARCHIVE_REFUSAL[refusal] : undefined;
  if (!term) return <SafeText className={cn("break-words", className)}>{error}</SafeText>;
  return (
    <span className={cn("flex min-w-0 flex-col items-start gap-0.5", className)}>
      <StatusBadge tone="critical" title={term.help}>
        {term.label}
      </StatusBadge>
      <SafeText className="break-words">{error}</SafeText>
    </span>
  );
}
