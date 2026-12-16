import * as React from "react";
import { Combobox } from "@base-ui/react/combobox";
import { useQuery } from "@tanstack/react-query";
import { XIcon } from "lucide-react";
import { client, unwrap } from "@/api/http";
import type { KnownDevice } from "@/api/types";
import { Input } from "@/components/ui/input";
import { escapeControl } from "@/lib/text";

/** The most devices the list shows at once: typing narrows it. */
const SHOWN = 100;

/** The clients and UniFi devices the edges' controllers list. */
export function useKnownDevices() {
  return useQuery({ queryKey: ["unifi", "known-devices"], queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/known-devices", { signal })) });
}

const labelOf = (d: KnownDevice) => escapeControl(d.name ?? d.mac);

/** Chooses one of the known devices by name or MAC. Its value is the controller's ID of it. */
export function DevicePicker({ id, value, onChange }: Readonly<{ id: string; value: string | undefined; onChange: (id: string | undefined) => void }>) {
  const known = useKnownDevices();
  const devices = React.useMemo(() => [...(known.data ?? [])].sort((a, b) => labelOf(a).localeCompare(labelOf(b))), [known.data]);
  // An ID no controller lists stays visible as itself, as does any ID until the list is read.
  // Kept between renders: a new object for the same device would put its name back over what is typed.
  const read = known.data !== undefined;
  const selected = React.useMemo(() => (value ? (devices.find((d) => d.id === value) ?? { id: value, mac: "", edge: "", unifi_device: false, name: read ? `${value} (not found)` : value }) : null), [devices, value, read]);
  let none = "No device matches. Use Source address for one no controller lists.";
  if (known.isPending) none = "Reading the devices…";
  if (known.isError) none = "The devices could not be read.";
  return (
    <Combobox.Root
      items={devices}
      limit={SHOWN}
      value={selected}
      onValueChange={(d) => onChange(d?.id)}
      itemToStringLabel={labelOf}
      isItemEqualToValue={(a, b) => a.id === b.id}
      filter={(d, text) => [d.name, d.mac].some((s) => s?.toLowerCase().includes(text.trim().toLowerCase()))}
    >
      <Combobox.InputGroup className="relative">
        <Combobox.Input id={id} render={<Input className="pr-8" />} placeholder="Any device" autoComplete="off" />
        <Combobox.Clear aria-label="Any device" className="absolute inset-y-0 right-0 flex w-8 items-center justify-center text-muted-foreground hover:text-foreground">
          <XIcon className="size-4" aria-hidden />
        </Combobox.Clear>
      </Combobox.InputGroup>
      <Combobox.Portal>
        <Combobox.Positioner align="start" sideOffset={4} className="z-50">
          <Combobox.Popup className="max-h-[min(20rem,var(--available-height))] min-w-(--anchor-width) max-w-(--available-width) overflow-y-auto rounded-md border bg-popover p-1 text-popover-foreground shadow-md outline-none">
            <Combobox.Empty className="text-small text-muted-foreground">
              <span className="block px-2 py-1.5">{none}</span>
            </Combobox.Empty>
            <Combobox.List aria-label="Devices">
              {(d: KnownDevice) => (
                <Combobox.Item key={`${d.edge}/${d.id}`} value={d} className="rounded-sm px-2 py-1.5 text-sm [overflow-wrap:anywhere] outline-hidden select-none data-[highlighted]:bg-accent data-[highlighted]:text-accent-foreground">
                  {labelOf(d)}
                  <span className="block text-caption text-muted-foreground">
                    <span className="font-mono">{escapeControl(d.mac)}</span> on {escapeControl(d.edge)}
                  </span>
                </Combobox.Item>
              )}
            </Combobox.List>
          </Combobox.Popup>
        </Combobox.Positioner>
      </Combobox.Portal>
    </Combobox.Root>
  );
}
