import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { renderLive } from "./clients-test-fixtures";

const PROXY = { id: "px-1", name: "Lab Proxy", protocol: "socks5", address: "192.0.2.10:1080", reachable_from: { core: true, edges: "all" } };

function serve(put?: (body: Record<string, unknown>) => unknown) {
  let saved: Record<string, unknown> = { ...PROXY };
  const puts: Record<string, unknown>[] = [];
  mockApi([
    { method: "GET", path: "/proxies", body: () => ({ items: [saved], next_cursor: null }) },
    { method: "GET", path: "/proxies/px-1", body: () => saved },
    {
      method: "PUT",
      path: "/proxies/px-1",
      body: (call: Call) => {
        const body = call.body as Record<string, unknown>;
        puts.push(body);
        const refused = put?.(body);
        if (refused) return refused;
        saved = body;
        return { ok: true };
      },
    },
  ]);
  return {
    puts,
    changeElsewhere: (patch: Record<string, unknown>) => {
      saved = { ...saved, ...patch };
    },
  };
}

async function openTitle(name = "Lab Proxy") {
  const panel = await screen.findByRole("complementary", { name: "Details" });
  fireEvent.click(await within(panel).findByRole("button", { name: `Rename ${name}` }));
  return within(panel).getByRole("textbox", { name: "Rename" });
}

describe("renaming from the inspector title", () => {
  it("saves only the name, on what Core has by then", async () => {
    const api = serve();
    renderLive("/proxies/px-1");
    const input = await openTitle();
    api.changeElsewhere({ address: "192.0.2.99:1080" });
    fireEvent.change(input, { target: { value: " Egress " } });
    fireEvent.keyDown(input, { key: "Enter" });

    expect(await screen.findByRole("button", { name: "Rename Egress" })).toBeInTheDocument();
    expect(screen.getByText("Renamed to Egress")).toBeInTheDocument();
    expect(api.puts).toEqual([{ ...PROXY, name: "Egress", address: "192.0.2.99:1080" }]);
  });

  it("keeps the text with Core's reason when the save fails, and Escape cancels", async () => {
    const api = serve(() => reply(422, { error: { code: "invalid", message: "That name is taken." } }));
    renderLive("/proxies/px-1");
    const input = await openTitle();
    fireEvent.change(input, { target: { value: "Taken" } });
    fireEvent.keyDown(input, { key: "Enter" });
    expect(await screen.findByText("That name is taken.")).toBeInTheDocument();
    expect(input).toHaveValue("Taken");

    fireEvent.keyDown(input, { key: "Escape" });
    expect(await screen.findByRole("button", { name: "Rename Lab Proxy" })).toBeInTheDocument();
    expect(api.puts).toHaveLength(1);
  });

  it("asks for a name when Enter would save none, and keeps the old one when the focus leaves", async () => {
    const { puts } = serve();
    renderLive("/proxies/px-1");
    const title = await openTitle();
    fireEvent.change(title, { target: { value: "  " } });
    fireEvent.keyDown(title, { key: "Enter" });
    expect(await screen.findByText("Enter a name.")).toBeInTheDocument();
    fireEvent.blur(title);
    expect(await screen.findByRole("button", { name: "Rename Lab Proxy" })).toBeInTheDocument();
    expect(puts).toEqual([]);
  });

  it("leaves the keys of an input method to it, and saves once at the next Enter", async () => {
    const api = serve();
    renderLive("/proxies/px-1");
    const input = await openTitle();
    fireEvent.change(input, { target: { value: "家庭" } });
    // WebKit ends the composition before the key, which then has only the code 229.
    for (const composing of [{ isComposing: true }, { keyCode: 229 }]) {
      for (const key of ["Enter", "Escape"]) expect(fireEvent.keyDown(input, { key, ...composing })).toBe(true);
    }
    expect(input).toHaveValue("家庭");
    expect(input).toHaveAttribute("aria-busy", "false");

    fireEvent.keyDown(input, { key: "Enter" });
    expect(await screen.findByRole("button", { name: "Rename 家庭" })).toBeInTheDocument();
    expect(api.puts).toEqual([{ ...PROXY, name: "家庭" }]);
  });

  it("leaves a name that changed elsewhere alone", async () => {
    const api = serve();
    const { qc } = renderLive("/proxies/px-1");
    const input = await openTitle();
    api.changeElsewhere({ name: "Elsewhere" });
    await act(() => qc.invalidateQueries());
    expect(await screen.findAllByText("Elsewhere")).not.toHaveLength(0);
    fireEvent.change(input, { target: { value: "Mine" } });
    fireEvent.keyDown(input, { key: "Enter" });
    expect(screen.getByText(/renamed to “Elsewhere” in the meantime/)).toBeInTheDocument();
    fireEvent.change(input, { target: { value: "Lab Proxy" } });
    fireEvent.blur(input);
    fireEvent.click(await screen.findByRole("button", { name: "Rename Elsewhere" }));

    // The name typed here is the one that it got elsewhere.
    const again = screen.getByRole("textbox", { name: "Rename" });
    api.changeElsewhere({ name: "Mine" });
    await act(() => qc.invalidateQueries());
    expect(await screen.findAllByText("Mine")).not.toHaveLength(0);
    fireEvent.change(again, { target: { value: "Mine" } });
    fireEvent.keyDown(again, { key: "Enter" });
    expect(await screen.findByRole("button", { name: "Rename Mine" })).toBeInTheDocument();
    expect(api.puts).toEqual([]);
  });

  it("doesn't write over a name saved elsewhere that the page hasn't read yet, unless it is the same", async () => {
    const api = serve();
    renderLive("/proxies/px-1");
    const input = await openTitle();
    api.changeElsewhere({ name: "Elsewhere" });
    fireEvent.change(input, { target: { value: "Mine" } });
    fireEvent.keyDown(input, { key: "Enter" });
    expect(await screen.findByText("It was renamed to “Elsewhere” in the meantime.")).toBeInTheDocument();
    expect(input).toHaveValue("Mine");
    expect(api.puts).toEqual([]);

    fireEvent.keyDown(input, { key: "Escape" });
    const again = await openTitle("Elsewhere");
    api.changeElsewhere({ name: "Mine" });
    fireEvent.change(again, { target: { value: "Mine" } });
    fireEvent.keyDown(again, { key: "Enter" });
    expect(await screen.findByRole("button", { name: "Rename Mine" })).toBeInTheDocument();
    expect(api.puts).toEqual([{ ...PROXY, name: "Mine" }]);
  });

  it("goes on saving when the inspector closes, and reports a failure", async () => {
    let answer = () => {};
    serve(() => new Promise((resolve) => {
      answer = () => resolve(reply(422, { error: { code: "invalid", message: "That name is taken." } }));
    }));
    renderLive("/proxies/px-1");
    const input = await openTitle();
    fireEvent.change(input, { target: { value: "Taken" } });
    fireEvent.blur(input);
    await waitFor(() => expect(input).toHaveAttribute("aria-busy", "true"));
    fireEvent.click(screen.getByRole("button", { name: "Close details" }));
    await waitFor(() => expect(screen.queryByRole("complementary", { name: "Details" })).toBeNull());
    expect(screen.queryByText("Discard unsaved changes?")).toBeNull();
    answer();
    expect(await screen.findByText("Could not rename Lab Proxy. That name is taken.")).toBeInTheDocument();
  });

  it("asks to finish unsaved settings first", async () => {
    const api = serve();
    renderLive("/proxies/px-1/settings");
    fireEvent.change(await screen.findByRole("textbox", { name: "Name" }), { target: { value: "Draft" } });
    fireEvent.click(screen.getByRole("button", { name: "Rename Lab Proxy" }));
    expect(screen.getByText("Save or cancel your changes first.")).toBeInTheDocument();
    expect(screen.queryByRole("textbox", { name: "Rename" })).toBeNull();
    await waitFor(() => expect(api.puts).toEqual([]));
  });
});
