// The New header actions on the seven live list pages with a creation route are links (#1338):
// the browser keeps new tabs, new windows and copying the address, and a plain click still goes
// through the console's router and its discard guard.
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi } from "@/test/mock-api";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return render(<LiveApp queryClient={qc} />);
}

const CREATE_LINKS = [
  ["/unifi-devices", "New gateway", "/unifi-devices/new"],
  ["/profiles", "New profile", "/profiles/new"],
  ["/forward-zones", "New forward zone", "/forward-zones/new"],
  ["/proxies", "New proxy", "/proxies/new"],
  ["/sqs-queues", "New SQS queue", "/sqs-queues/new"],
  ["/secrets", "New secret", "/secrets/new"],
  ["/trust-stores", "New trust store", "/trust-stores/new"],
] as const;

const details = () => screen.queryByRole("complementary", { name: "Details" });

// A click the browser handles itself: a new tab, a new window, or a middle click. Returns whether
// the console took it over.
function browserClick(link: HTMLElement, init: MouseEventInit) {
  let handled = false;
  document.addEventListener(
    "click",
    (event) => {
      handled = event.defaultPrevented;
      event.preventDefault(); // Suppress jsdom's own attempt to follow the link.
    },
    { once: true },
  );
  fireEvent.click(link, init);
  return handled;
}

describe("live New header links", () => {
  it.each(CREATE_LINKS)("%s opens its creation route %#", async (listPath, name, createPath) => {
    mockApi();
    renderLive(listPath);
    const link = await screen.findByRole("link", { name });
    expect(link).toHaveAttribute("href", createPath);
    expect(link).toHaveClass("action", "secondary");
    expect(screen.queryByRole("button", { name })).toBeNull();

    for (const init of [{ ctrlKey: true }, { metaKey: true }, { shiftKey: true }, { button: 1 }]) {
      expect(browserClick(link, init)).toBe(false);
    }
    expect(window.location.pathname).toBe(listPath);
    expect(details()).toBeNull();

    fireEvent.click(link);
    await waitFor(() => expect(window.location.pathname).toBe(createPath));
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(within(inspector).getAllByText(name).length).toBeGreaterThan(0);

    window.history.back();
    await waitFor(() => expect(window.location.pathname).toBe(listPath));
    await waitFor(() => expect(details()).toBeNull());
  });

  it.each(CREATE_LINKS)("%s loads its creation route directly %#", async (_listPath, name, createPath) => {
    mockApi();
    renderLive(createPath);
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(within(inspector).getAllByText(name).length).toBeGreaterThan(0);
    expect(window.location.pathname).toBe(createPath);
  });

  it("keeps the period of the list", async () => {
    mockApi([{ path: "/plugins", body: { items: [], max_size: 1 } }]);
    renderLive("/plugins?window=1h");
    const link = await screen.findByRole("link", { name: "Upload plugin" });
    expect(link).toHaveAttribute("href", "/plugins/new?window=1h");
    fireEvent.click(link);
    await waitFor(() => expect(window.location.pathname).toBe("/plugins/new"));
    expect(window.location.search).toBe("?window=1h");
  });

  it("keeps a draft when New is opened in a new tab, and asks before a plain click discards it", async () => {
    mockApi();
    renderLive("/profiles/default/settings");
    const nameInput = await screen.findByLabelText<HTMLInputElement>("Profile name");
    fireEvent.change(nameInput, { target: { value: "Default draft" } });
    const link = screen.getByRole("link", { name: "New profile" });

    for (const init of [{ ctrlKey: true }, { metaKey: true }, { button: 1 }]) {
      expect(browserClick(link, init)).toBe(false);
    }
    expect(window.location.pathname).toBe("/profiles/default/settings");
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(nameInput.value).toBe("Default draft");

    fireEvent.click(link);
    const prompt = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(prompt).getByRole("button", { name: /Keep editing/i }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(window.location.pathname).toBe("/profiles/default/settings");
    expect(screen.getByLabelText<HTMLInputElement>("Profile name").value).toBe("Default draft");

    fireEvent.click(link);
    fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: /Discard/i }));
    await waitFor(() => expect(window.location.pathname).toBe("/profiles/new"));
    expect(await screen.findByLabelText<HTMLInputElement>("Profile name")).toHaveValue("");
  });
});
