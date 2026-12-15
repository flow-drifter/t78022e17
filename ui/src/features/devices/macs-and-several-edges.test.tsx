// Devices' MACs, alerts of several edges and lookup blocks, as core sends them.
import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5 } from "@/test/core-w5";
import type { SeenDevice } from "@/api/types";

const T = { timeout: 8000 };

describe("devices' MACs, alerts of several edges, lookup blocks", () => {
  const devices = (W5["/devices"] as { items: SeenDevice[] }).items;
  const byAddress = devices.find((d) => d.key === "192.0.2.11")!;

  it("shows an address-keyed device's MAC as seen at its address, without speaking for the device", async () => {
    // Core c58ba80: `mac` null, `macs` the MAC logged at its address (maybe another device's).
    expect(byAddress.mac).toBeNull();
    expect(byAddress.macs).toEqual(["02:aa:bb:cc:dd:02"]);
    mockApi();
    renderApp("/devices");
    const table = await screen.findByRole("table", { name: "Seen devices" }, T);
    const row = within(table).getByRole("link", { name: "192.0.2.11" }).closest("tr")!;
    expect(within(row).getByText("02:aa:bb:cc:dd:02")).toBeInTheDocument();
    expect(within(row).getByText("seen at its address")).toBeInTheDocument();
    // A locally administered MAC, but not this device's own: no private-MAC mark here.
    expect(within(row).queryByText("private MAC")).toBeNull();
    const own = within(table).getByRole("link", { name: "02:aa:bb:cc:dd:02" }).closest("tr")!;
    expect(within(own).getByText("private MAC")).toBeInTheDocument();
    expect(within(own).queryByText("seen at its address")).toBeNull();
  });

});
