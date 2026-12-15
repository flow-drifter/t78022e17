import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it } from "vitest";
import { mockApi } from "@/test/mock-api";
import { DevicePicker } from "./picker";

it("keeps what is typed over an ID no controller lists when the page around it renders again", async () => {
  mockApi([{ method: "GET", path: "/unifi/known-devices", body: [{ id: "c-tv", edge: "e1", mac: "02:00:00:00:00:21", name: "Living room TV" }] }]);
  const client = new QueryClient();
  const picker = () => (
    <QueryClientProvider client={client}>
      <DevicePicker id="device" value="gone" onChange={() => {}} />
    </QueryClientProvider>
  );
  const { rerender } = render(picker());
  const box = screen.getByRole("combobox");
  await waitFor(() => expect(box).toHaveValue("gone (not found)"));
  await userEvent.setup().type(box, "living", { initialSelectionStart: 0, initialSelectionEnd: 16 });
  expect(box).toHaveValue("living");
  rerender(picker());
  expect(box).toHaveValue("living");
  expect(screen.getByRole("listbox", { name: "Devices" })).toBeInTheDocument();
  expect(screen.getByRole("option", { name: /Living room TV/ })).toBeInTheDocument();
});
