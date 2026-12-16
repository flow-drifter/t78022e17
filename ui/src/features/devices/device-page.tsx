import { Navigate, useParams, useSearch } from "@tanstack/react-router";
import { Empty, PageHeader } from "@/components/patterns/page";
import { ErrorState, LoadingState } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { useKnownDevices } from "./picker";
import type { DeviceSearch } from "./search";

/**
 * A query, an alert or a trial names a device by the controller's ID of it, not by
 * which list it is in. This opens the device's one page, on its activity.
 */
export function DevicePage() {
  const { id = "" } = useParams({ strict: false });
  // Its page is its edge's: the edge a link was filtered by is not carried on.
  const { edge: _edge, ...search }: DeviceSearch = useSearch({ strict: false });
  const known = useKnownDevices();
  const device = known.data?.find((d) => d.id === id);
  if (device) return <Navigate replace to={device.unifi_device ? "/unifi-devices/$id" : "/client-devices/$id"} params={{ id }} search={{ ...search, tab: "activity" }} />;
  return (
    <div className="space-y-4">
      <PageHeader title={<SafeText>{id}</SafeText>} crumbs={[{ label: "Client Devices", to: "/client-devices" }, { label: "Device" }]} />
      {known.data && (
        <Empty title="Device not listed">
          No edge&apos;s UniFi controller lists a device with this ID now. A controller gives a device it forgot and found again a new ID.
        </Empty>
      )}
      {known.isPending && <LoadingState rows={6} />}
      {known.error && !known.data && <ErrorState error={known.error} onRetry={() => void known.refetch()} />}
    </div>
  );
}
