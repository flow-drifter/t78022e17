import { expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { mockApi } from "@/test/mock-api";
import { DeviceName } from "./names";

const MAC = "02:00:00:00:00:21";
const device = (edge: string, name: string | null, mac = MAC) => ({ id: `${edge}-${mac}`, edge, mac, name, unifi_device: false });

it("names a device as its edge's controller does, else as another's, else by its MAC", async () => {
  mockApi([{ method: "GET", path: "/unifi/known-devices", body: [device("e1", "TV"), device("e2", "Television"), device("e1", null, "02:00:00:00:00:22")] }]);
  render(
    <QueryClientProvider client={new QueryClient()}>
      <DeviceName mac={MAC} edge="e2" />
      <DeviceName mac={MAC} edge="e3" />
      <DeviceName mac="02:00:00:00:00:22" edge="e1" />
    </QueryClientProvider>,
  );
  expect(await screen.findByText("Television")).toBeInTheDocument();
  expect(screen.getByText("TV").parentElement).toHaveAttribute("title", MAC);
  expect(screen.getByText("02:00:00:00:00:22").parentElement).not.toHaveAttribute("title");
});
