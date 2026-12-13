import { useState } from "react";
import { MonitorSmartphoneIcon, RouterIcon, WifiIcon, NetworkIcon } from "lucide-react";
import { API_BASE } from "@/api/http";

interface DeviceIconProps {
  id?: string | null;
  kind: "gateway" | "infrastructure" | "wired" | "wireless";
}

const fallback = { gateway: RouterIcon, infrastructure: NetworkIcon, wired: MonitorSmartphoneIcon, wireless: WifiIcon };

export function DeviceIcon({ id, kind }: DeviceIconProps) {
  const [failed, setFailed] = useState<string>();
  const Icon = fallback[kind];
  // The controller may report an external image. Only a local content hash can select an image here.
  if (!id || id === failed || !/^[a-f0-9]{64}$/.test(id)) {
    return <Icon aria-hidden className="mt-1 size-5 shrink-0 text-muted-foreground" />;
  }
  return <img alt="" width={24} height={24} loading="lazy" decoding="async" referrerPolicy="no-referrer"
    key={id} src={API_BASE + "/unifi/icons/" + id} className="size-6 shrink-0 object-contain" onError={() => setFailed(id)} />;
}
