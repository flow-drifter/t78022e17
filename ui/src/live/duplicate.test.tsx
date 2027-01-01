import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { viewOf } from "@/test/net-model";
import { LiveApp } from "./app";
import { copyName, freeId } from "./duplicate";

type Rec = Record<string, unknown>;
const list = (path: string, items: unknown[]): Route => ({ method: "GET", path, pure: true, body: { items, next_cursor: null } });

/** Opens the address over `routes` and keeps what the console sends to create a record of `kind`. */
function open(address: string, kind: string, routes: Route[]) {
  const posts: Rec[] = [];
  const { calls } = mockApi([
    ...routes,
    {
      method: "POST",
      path: `/${kind}`,
      status: 201,
      body: ({ body }: Call) => {
        posts.push(body as Rec);
        return { id: (body as Rec).id, entity: body };
      },
    },
  ]);
  window.history.replaceState(null, "", address);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
  return { posts, writes: () => calls.filter((c) => c.method !== "GET" && !c.path.endsWith("/resolve")) };
}

const panel = async (title: string) => (await screen.findByText(title, { selector: "strong" })).closest<HTMLElement>("aside, [role=complementary]")!;
const duplicate = async (noun: string) => fireEvent.click(await screen.findByRole("button", { name: `Duplicate ${noun}` }));
const create = (button: string) => fireEvent.click(screen.getByRole("button", { name: button }));

describe("the name and ID of a copy", () => {
  it("takes the first that no other record has", () => {
    const records = [{ id: "quad9", name: "Quad9" }, { id: "quad9-copy", name: "QUAD9 copy " }];
    expect(copyName({ name: "Cloudflare" }, records)).toBe("Cloudflare copy");
    expect(copyName({ name: "Quad9" }, records)).toBe("Quad9 copy 2");
    expect(copyName({ name: "Quad9 copy" }, records)).toBe("Quad9 copy 2");
    expect(copyName({ name: "x".repeat(128) }, records)).toHaveLength(100);
    expect(freeId("quad9", records)).toBe("quad9-2");
    expect(freeId("new-group", records)).toBe("new-group");
    const long = "x".repeat(48);
    expect(freeId(long, [{ id: long }])).toBe(`${"x".repeat(44)}-2`);
  });
});

describe("duplicating an upstream group", () => {
  const stored = {
    id: "cloudflare",
    name: "Cloudflare",
    preset: { id: "cloudflare", params: {} },
    exclude: ["v6a"],
    upstreams: ["own-b", "own-a"],
    strategy: "failover",
    proxy: null,
  };
  const view = viewOf("group", stored);
  const effective = view.effective;
  const routes = (groups: unknown[] = [{ ...effective, system: true }]): Route[] => [
    list("/upstream-groups", groups),
    { method: "GET", path: "/upstream-groups/cloudflare/resolved", body: { ...view, stored: { ...stored, system: true } } },
    list("/upstreams", ["own-a", "own-b"].map((id) => ({ id, name: id, protocol: "dot", ip: "192.0.2.1", port: 853, tls_host: "dns.example", operator: "example" }))),
  ];

  it("copies what the group sets, under a name and an ID that are free", async () => {
    const api = open("/upstream-groups/cloudflare/settings", "upstream-groups", routes([{ ...effective, system: true }, { id: "other", name: "Cloudflare copy" }]));
    await duplicate("upstream group");
    const form = within(await panel("Duplicate upstream group"));
    expect(window.location.pathname).toBe("/upstream-groups/cloudflare/duplicate");
    expect(form.getByLabelText("Name")).toHaveValue("Cloudflare copy 2");
    expect(api.writes()).toEqual([]);

    create("Create upstream group");
    expect(await screen.findByText("Upstream group duplicated")).toBeInTheDocument();
    // The preset stays a reference, and `optimistic`, which the original inherits, isn't sent.
    expect(api.posts).toEqual([{ ...stored, id: "cloudflare-copy-2", name: "Cloudflare copy 2" }]);
    expect(api.writes()).toHaveLength(1);
    await waitFor(() => expect(window.location.pathname).toBe("/upstream-groups/cloudflare-copy-2"));
  });

  it("refuses a name that is taken, and goes back to the original by Cancel", async () => {
    const api = open("/upstream-groups/cloudflare/duplicate", "upstream-groups", routes());
    const form = within(await panel("Duplicate upstream group"));
    fireEvent.change(form.getByLabelText("Name"), { target: { value: "cloudflare" } });
    create("Create upstream group");
    expect(await screen.findByText("Another upstream group has this name.")).toBeInTheDocument();
    expect(api.writes()).toEqual([]);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(window.location.pathname).toBe("/upstream-groups/cloudflare/settings"));
    expect(await screen.findByLabelText("Name")).toHaveValue("Cloudflare");
  });

  it("waits until edits are applied or cancelled", async () => {
    open("/upstream-groups/cloudflare/settings", "upstream-groups", routes());
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Edited" } });
    expect(screen.getByRole("button", { name: "Duplicate upstream group" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("button", { name: "Duplicate upstream group" })).toBeEnabled();
  });

  it("opens no form for a group that is gone or can't be read", async () => {
    open("/upstream-groups/gone/duplicate", "upstream-groups", routes());
    expect(await screen.findByText("Upstream group not found")).toBeInTheDocument();
    expect(screen.queryByLabelText("Name")).toBeNull();
    cleanup();

    open("/upstream-groups/cloudflare/duplicate", "upstream-groups", [
      { method: "GET", path: "/upstream-groups/cloudflare/resolved", body: () => reply(503, { error: { code: "unavailable", message: "busy" } }) },
      ...routes(),
    ]);
    expect(await screen.findByText("Could not load upstream group settings")).toBeInTheDocument();
    expect(screen.queryByLabelText("Name")).toBeNull();
    cleanup();

    open("/upstream-groups/cloudflare/duplicate", "upstream-groups", [
      { method: "GET", path: "/upstream-groups/cloudflare/resolved", body: { ...view, stored: "<redacted>" } },
      ...routes(),
    ]);
    expect(await screen.findByText("This upstream group can’t be duplicated now")).toBeInTheDocument();
    expect(screen.queryByText("Duplicate upstream group")).toBeNull();
  });
});

describe("duplicating an upstream", () => {
  const copyOf = (stored: Rec, others: unknown[] = []) => {
    const view = viewOf("upstream", stored);
    return open(`/upstreams/${String(stored.id)}/settings`, "upstreams", [
      list("/upstreams", [view.effective, ...others]),
      { method: "GET", path: `/upstreams/${String(stored.id)}/resolved`, body: view },
    ]);
  };

  it("keeps a preset and what is set over it", async () => {
    const stored = { id: "q9", name: "Quad9", preset: { id: "quad9", params: { transport: "dot", address: "v4a" } }, port: 8853 };
    const api = copyOf(stored);
    await duplicate("upstream");
    await panel("Duplicate upstream");
    expect(screen.getByLabelText("Port")).toHaveValue(8853);
    create("Create upstream");
    expect(await screen.findByText("Upstream duplicated")).toBeInTheDocument();
    expect(api.posts).toEqual([{ ...stored, id: "quad9-copy", name: "Quad9 copy" }]);
    await waitFor(() => expect(window.location.pathname).toBe("/upstreams/quad9-copy"));
  });

  it("keeps every setting of one without a preset", async () => {
    const stored = {
      id: "lan", name: "LAN", preset: null, protocol: "doh", ip: "192.0.2.53", port: 8443, tls_host: "dns.example",
      path: "/q", operator: "lan", trust_store: "roots", block_page_ips: ["192.0.2.99"],
    };
    const api = copyOf(stored, [{ id: "lan-copy", name: "Another" }]);
    await duplicate("upstream");
    await panel("Duplicate upstream");
    create("Create upstream");
    expect(await screen.findByText("Upstream duplicated")).toBeInTheDocument();
    expect(api.posts).toEqual([{ ...stored, id: "lan-copy-2", name: "LAN copy" }]);
  });

  it("isn't offered for a member of a group's preset", async () => {
    open("/upstreams/cf--v4a/duplicate", "upstreams", [
      list("/upstreams", [{ id: "cf--v4a", name: "Cloudflare 1", owner: "cf", protocol: "dot", ip: "1.1.1.1" }]),
      { method: "GET", path: "/upstreams/cf--v4a/resolved", body: viewOf("upstream", { id: "cf--v4a", name: "Cloudflare 1" }) },
    ]);
    expect(await screen.findByText("Managed by upstream group")).toBeInTheDocument();
    expect(screen.queryByText("Duplicate upstream")).toBeNull();
  });
});
