import * as React from "react";
import { SafeText } from "@/components/patterns/text";
import { useKnownDevices } from "./picker";

/**
 * What UniFi calls the devices that records name by their MAC address: the name `edge`'s controller
 * has for it, else any other's that lists it. The MAC itself when none has one, or until the names are read.
 */
export function useDeviceNames(): (mac: string, edge?: string | null) => string {
  const known = useKnownDevices().data;
  return React.useMemo(() => {
    const names = new Map<string, string>();
    for (const d of known ?? []) {
      if (!d.name) continue;
      names.set(`${d.edge}/${d.mac}`, d.name);
      if (!names.has(d.mac)) names.set(d.mac, d.name);
    }
    return (mac, edge) => names.get(`${edge}/${mac}`) ?? names.get(mac) ?? mac;
  }, [known]);
}

/** A device by its name, with its MAC address on hover: `mac` is as the record has it, or the address of a device without one. */
export function DeviceName({ mac, edge }: Readonly<{ mac: string; edge?: string | null }>) {
  const nameOf = useDeviceNames();
  const name = nameOf(mac, edge);
  return (
    <span title={name === mac ? undefined : mac}>
      <SafeText>{name}</SafeText>
    </span>
  );
}
