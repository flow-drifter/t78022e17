import { Filter } from "lucide-react";
import { SettingHelp } from "../../console/primitives";

export function OverridesFilter({
  scope,
  enabled,
  count,
  onToggle,
}: Readonly<{
  scope: "client" | "system";
  enabled: boolean;
  count: number;
  onToggle: () => void;
}>) {
  const client = scope === "client";
  const help = client
    ? "The count includes the default profile and additional profiles set directly on this client. Each field counts once. The filter hides inherited fields and the unedited alias."
    : "The number counts explicit settings, including unsaved changes. The filter hides fields using Core defaults. Pending resets stay visible.";
  return (
    <div className="row settings-toolbar">
      <button type="button" className="action secondary" aria-pressed={enabled} onClick={onToggle}>
        <Filter size={14} />
        {enabled ? `Showing overrides (${count})` : `Overrides only (${count})`}
      </button>
      <SettingHelp
        label={client ? "Client profile overrides" : "System overrides"}
        help={`${help} Select the filter again to show all settings.`}
      />
    </div>
  );
}
