import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function chooseOption(comboboxName: string, optionName: string, container?: HTMLElement) {
  const scope = container ? within(container) : screen;
  const trigger = scope.getByRole("combobox", { name: comboboxName });
  fireEvent.click(trigger);
  const opt = await screen.findByRole("option", { name: optionName });
  fireEvent.pointerMove(opt);
  fireEvent.mouseEnter(opt);
  fireEvent.pointerDown(opt);
  fireEvent.mouseDown(opt);
  fireEvent.pointerUp(opt);
  fireEvent.mouseUp(opt);
  fireEvent.click(opt);
}

const CORP_DOT_UPSTREAM = {
  id: "u-dot",
  name: "Corp DoT",
  protocol: "dot",
  ip: "198.51.100.10",
  port: 853,
  tls_host: "dns.corp.example",
  operator: "corp",
  block_page_ips: [],
};

function listRoute(path: string, items: Record<string, unknown>[]): Route {
  return { method: "GET", path, pure: true, body: () => ({ items, next_cursor: null }) };
}

function createEntityRoute(path: string, sink: Record<string, unknown>[]): Route {
  return {
    method: "POST",
    path,
    body: (c: Call) => {
      const body = c.body as Record<string, unknown>;
      sink.push(body);
      return reply(201, { id: body.id, entity: body, warnings: [] });
    },
  };
}

function updateEntityRoute(path: string, id: string, sink: Record<string, unknown>[]): Route {
  return {
    method: "PUT",
    path,
    body: (c: Call) => {
      const body = c.body as Record<string, unknown>;
      sink.push(body);
      return { id, entity: body, warnings: [] };
    },
  };
}

function resolvedUpstreamRoute(upstream: typeof CORP_DOT_UPSTREAM): Route {
  const { block_page_ips: _omit, ...fields } = upstream;
  return {
    method: "GET",
    path: `/upstreams/${upstream.id}/resolved`,
    body: { stored: fields, inherited: {}, effective: fields, provenance: {}, layers: [] },
  };
}

async function settleDeferred(
  api: { calls: Call[] },
  refetchPath: string,
  trigger: () => void,
  expectSettled?: () => void,
) {
  const getsBefore = api.calls.filter((c) => c.method === "GET" && c.path === refetchPath).length;
  await act(async () => {
    trigger();
    await Promise.resolve();
  });
  await waitFor(() => {
    expectSettled?.();
    expect(api.calls.filter((c) => c.method === "GET" && c.path === refetchPath).length).toBeGreaterThan(getsBefore);
  });
  await act(async () => {
    await Promise.resolve();
  });
}

describe("nested dependency creation isolates child forms from parent forms", () => {
  it("keeps trust store validation, retry, and cancel local in New upstream until explicit parent submit", async () => {
    const trustStores: Record<string, unknown>[] = [];
    const createdUpstreams: Record<string, unknown>[] = [];
    let trustStoreAttempts = 0;

    const api = mockApi([
      listRoute("/upstreams", createdUpstreams),
      { method: "GET", path: "/upstreams/presets", body: [] },
      listRoute("/trust-stores", trustStores),
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/trust-stores",
        refuses: true,
        body: (c: Call) => {
          trustStoreAttempts += 1;
          if (trustStoreAttempts === 1) {
            return reply(422, {
              error: { code: "invalid", message: "trust store rejected on first attempt" },
            });
          }
          const body = c.body as Record<string, unknown>;
          trustStores.push(body);
          return reply(201, { id: body.id, entity: body, warnings: [] });
        },
      },
      createEntityRoute("/upstreams", createdUpstreams),
    ]);

    renderLive("/upstreams");
    fireEvent.click(await screen.findByRole("button", { name: /New upstream/i }));

    const parentDialog = await screen.findByRole("dialog", { name: "New upstream" });
    // Leave the parent incomplete (name only) to verify child submission neither writes
    // the parent nor surfaces unrelated parent errors.
    fireEvent.change(within(parentDialog).getByLabelText("Name"), { target: { value: "Corp DoT" } });

    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    const childDialog = await screen.findByRole("dialog", { name: "Create trust store" });

    // Client-side validation failure stays local to the child form.
    fireEvent.click(within(childDialog).getByRole("button", { name: "Create trust store" }));
    expect(await within(childDialog).findByText("Enter a name for the trust store.")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/trust-stores")).toHaveLength(0);
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstreams")).toHaveLength(0);

    // Server-side validation failure stays local and allows retry without submitting parent.
    fireEvent.change(within(childDialog).getByLabelText("Name"), { target: { value: "Internal CA" } });
    fireEvent.click(within(childDialog).getByRole("button", { name: "Create trust store" }));
    expect(await within(childDialog).findByText(/trust store rejected on first attempt/i)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstreams")).toHaveLength(0);

    // Retry succeeds, selects the created trust store, and keeps parent open without writing it.
    fireEvent.click(within(childDialog).getByRole("button", { name: "Create trust store" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/trust-stores")).toHaveLength(2);
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstreams")).toHaveLength(0);
    expect(within(parentDialog).queryByText("Could not create upstream")).not.toBeInTheDocument();
    expect(within(parentDialog).getByRole("combobox", { name: "Trust store" })).toHaveTextContent("Internal CA");

    // Fill remaining parent draft fields, then verify Cancel and Escape keep the parent open and draft intact.
    fireEvent.change(within(parentDialog).getByLabelText("IP address"), { target: { value: "198.51.100.10" } });
    fireEvent.change(within(parentDialog).getByLabelText("DNS provider"), { target: { value: "corp" } });
    fireEvent.change(within(parentDialog).getByLabelText("TLS hostname"), { target: { value: "dns.corp.example" } });

    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    const cancelDialog = await screen.findByRole("dialog", { name: "Create trust store" });
    fireEvent.change(within(cancelDialog).getByLabelText("Name"), { target: { value: "Discarded CA" } });
    fireEvent.click(within(cancelDialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(screen.getByRole("dialog", { name: "New upstream" })).toBeInTheDocument();

    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    const escDialog = await screen.findByRole("dialog", { name: "Create trust store" });
    fireEvent.keyDown(escDialog, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(screen.getByRole("dialog", { name: "New upstream" })).toBeInTheDocument();

    // Parent draft stayed intact and still no parent write happened.
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Corp DoT");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("IP address").value).toBe("198.51.100.10");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("DNS provider").value).toBe("corp");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("TLS hostname").value).toBe("dns.corp.example");
    expect(within(parentDialog).getByRole("combobox", { name: "Trust store" })).toHaveTextContent("Internal CA");
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstreams")).toHaveLength(0);

    // Explicit parent submit sends exactly one POST /upstreams with the new trust store.
    fireEvent.click(within(parentDialog).getByRole("button", { name: "Create upstream" }));
    await waitFor(() => expect(createdUpstreams).toHaveLength(1));
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstreams")).toHaveLength(1);
    expect(createdUpstreams[0]).toMatchObject({
      id: "corp-dot",
      name: "Corp DoT",
      protocol: "dot",
      ip: "198.51.100.10",
      port: 853,
      operator: "corp",
      tls_host: "dns.corp.example",
      trust_store: "internal-ca",
    });
  });

  it("ignores late child create success and error results after the dialog is dismissed", async () => {
    const trustStores: Record<string, unknown>[] = [];
    const firstWrite = deferred<unknown>();
    const secondWrite = deferred<unknown>();
    let callIndex = 0;

    const api = mockApi([
      { method: "GET", path: "/upstreams", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstreams/presets", body: [] },
      { method: "GET", path: "/trust-stores", pure: true, body: () => ({ items: trustStores, next_cursor: null }) },
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/trust-stores",
        refuses: true,
        body: async (c: Call) => {
          callIndex += 1;
          const body = c.body as Record<string, unknown>;
          if (callIndex === 1) {
            await firstWrite.promise;
            trustStores.push(body);
            return reply(201, { id: body.id, entity: body, warnings: [] });
          }
          return await secondWrite.promise;
        },
      },
    ]);

    renderLive("/upstreams");
    fireEvent.click(await screen.findByRole("button", { name: /New upstream/i }));
    const parentDialog = await screen.findByRole("dialog", { name: "New upstream" });
    fireEvent.change(within(parentDialog).getByLabelText("Name"), { target: { value: "Late Upstream" } });

    // Start creating a trust store, then cancel while the request is still in flight.
    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    const firstChild = await screen.findByRole("dialog", { name: "Create trust store" });
    fireEvent.change(within(firstChild).getByLabelText("Name"), { target: { value: "Late CA" } });
    fireEvent.click(within(firstChild).getByRole("button", { name: "Create trust store" }));
    await waitFor(() => expect(api.calls.filter((c) => c.method === "POST" && c.path === "/trust-stores")).toHaveLength(1));

    fireEvent.click(within(firstChild).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());

    // Reopen a second child dialog while the first request finishes late; it must stay open and untouched.
    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    const secondChild = await screen.findByRole("dialog", { name: "Create trust store" });
    await settleDeferred(api, "/trust-stores", () => firstWrite.resolve(undefined), () => {
      expect(trustStores).toHaveLength(1);
    });

    expect(screen.getByRole("dialog", { name: "Create trust store" })).toBe(secondChild);
    expect(screen.queryByText("Trust store created")).not.toBeInTheDocument();

    // Start a second write, dismiss via Close button, then settle with an error; nothing leaks.
    fireEvent.change(within(secondChild).getByLabelText("Name"), { target: { value: "Failed Late CA" } });
    fireEvent.click(within(secondChild).getByRole("button", { name: "Create trust store" }));
    await waitFor(() => expect(api.calls.filter((c) => c.method === "POST" && c.path === "/trust-stores")).toHaveLength(2));

    fireEvent.click(within(secondChild).getByRole("button", { name: "Close" }));
    const discardPrompt = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(discardPrompt).getByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    await settleDeferred(api, "/trust-stores", () =>
      secondWrite.resolve(reply(422, { error: { code: "invalid", message: "late failure should be ignored" } })),
    );

    // Parent trust store remained on Mozilla roots and draft stayed intact with zero parent writes.
    expect(within(parentDialog).getByRole("combobox", { name: "Trust store" })).toHaveTextContent("Public roots (Mozilla)");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Late Upstream");
    expect(screen.queryByText(/late failure should be ignored/i)).not.toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstreams")).toHaveLength(0);
  });

  it("keeps nested proxy creation isolated in New upstream group until explicit Create group", async () => {
    const proxies: Record<string, unknown>[] = [];
    const createdGroups: Record<string, unknown>[] = [];
    const lateProxy = deferred<unknown>();
    let proxyAttempts = 0;

    const api = mockApi([
      { method: "GET", path: "/upstreams", body: { items: [CORP_DOT_UPSTREAM], next_cursor: null } },
      listRoute("/upstream-groups", createdGroups),
      { method: "GET", path: "/upstream-groups/presets", body: [] },
      listRoute("/proxies", proxies),
      {
        method: "POST",
        path: "/proxies",
        refuses: true,
        body: async (c: Call) => {
          proxyAttempts += 1;
          const body = c.body as Record<string, unknown>;
          if (proxyAttempts === 1) {
            return reply(422, { error: { code: "invalid", message: "proxy address refused" } });
          }
          if (proxyAttempts === 3) {
            await lateProxy.promise;
          }
          proxies.push(body);
          return reply(201, { id: body.id, entity: body, warnings: [] });
        },
      },
      createEntityRoute("/upstream-groups", createdGroups),
    ]);

    renderLive("/groups");
    fireEvent.click(await screen.findByRole("button", { name: /New upstream group/i }));

    const parentDialog = await screen.findByRole("dialog", { name: "New upstream group" });
    fireEvent.change(within(parentDialog).getByLabelText("Name"), { target: { value: "Encrypted Group" } });
    await chooseOption("Add upstream", "Corp DoT (DOT · 198.51.100.10:853)", parentDialog);
    await chooseOption("Selection strategy", "Failover (in order)", parentDialog);

    // Open nested proxy creation and test client validation, server failure, and retry.
    await chooseOption("Outbound proxy", "+ Create proxy", parentDialog);
    const childDialog = await screen.findByRole("dialog", { name: "Create proxy" });

    fireEvent.change(within(childDialog).getByLabelText("Name"), { target: { value: "Corp Proxy" } });
    fireEvent.change(within(childDialog).getByLabelText("IP address and port"), { target: { value: "not-an-ip" } });
    fireEvent.click(within(childDialog).getByRole("button", { name: "Create proxy" }));
    expect(await within(childDialog).findByText(/Enter an IP address and port/i)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/proxies")).toHaveLength(0);
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstream-groups")).toHaveLength(0);

    fireEvent.change(within(childDialog).getByLabelText("IP address and port"), { target: { value: "192.0.2.10:3128" } });
    fireEvent.click(within(childDialog).getByRole("button", { name: "Create proxy" }));
    expect(await within(childDialog).findByText(/proxy address refused/i)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstream-groups")).toHaveLength(0);

    // Retry succeeds and selects the created proxy without submitting the parent group.
    fireEvent.click(within(childDialog).getByRole("button", { name: "Create proxy" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create proxy" })).not.toBeInTheDocument());
    expect(within(parentDialog).getByRole("combobox", { name: "Outbound proxy" })).toHaveTextContent("Corp Proxy");
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstream-groups")).toHaveLength(0);

    // Start a slow second proxy create, cancel it, then resolve late: selected proxy must remain Corp Proxy.
    await chooseOption("Outbound proxy", "+ Create proxy", parentDialog);
    const slowChild = await screen.findByRole("dialog", { name: "Create proxy" });
    fireEvent.change(within(slowChild).getByLabelText("Name"), { target: { value: "Slow Proxy" } });
    fireEvent.change(within(slowChild).getByLabelText("IP address and port"), { target: { value: "192.0.2.20:3128" } });
    fireEvent.click(within(slowChild).getByRole("button", { name: "Create proxy" }));
    await waitFor(() => expect(api.calls.filter((c) => c.method === "POST" && c.path === "/proxies")).toHaveLength(3));

    fireEvent.click(within(slowChild).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create proxy" })).not.toBeInTheDocument());
    await settleDeferred(api, "/proxies", () => lateProxy.resolve(undefined), () => {
      expect(proxies).toHaveLength(2);
    });

    expect(within(parentDialog).getByRole("combobox", { name: "Outbound proxy" })).toHaveTextContent("Corp Proxy");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Encrypted Group");
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstream-groups")).toHaveLength(0);

    // Explicit parent submit writes exactly one upstream group referencing corp-proxy.
    fireEvent.click(within(parentDialog).getByRole("button", { name: "Create group" }));
    await waitFor(() => expect(createdGroups).toHaveLength(1));
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstream-groups")).toHaveLength(1);
    expect(createdGroups[0]).toMatchObject({
      id: "encrypted-group",
      name: "Encrypted Group",
      upstreams: ["u-dot"],
      strategy: "failover",
      proxy: "corp-proxy",
    });
  });

  it("keeps secret, proxy, and trust store creation local in New HTTP lookup provider until explicit Create provider", async () => {
    const secrets: Record<string, unknown>[] = [];
    const proxies: Record<string, unknown>[] = [];
    const trustStores: Record<string, unknown>[] = [];
    const createdProviders: Record<string, unknown>[] = [];
    const lateSecret = deferred<unknown>();
    let secretAttempts = 0;

    const api = mockApi([
      listRoute("/lookup-providers", createdProviders),
      { method: "GET", path: "/lookup-modules", body: [] },
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstreams", body: { items: [], next_cursor: null } },
      listRoute("/proxies", proxies),
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      listRoute("/secrets", secrets),
      listRoute("/trust-stores", trustStores),
      {
        method: "PUT",
        path: /^\/secrets\/[^/]+$/,
        refuses: true,
        body: async (c: Call) => {
          secretAttempts += 1;
          const name = decodeURIComponent(c.path.slice("/secrets/".length));
          const body = c.body as Record<string, unknown>;
          if (secretAttempts === 1) {
            return reply(409, { error: { code: "conflict", message: "secret write conflict, retry" } });
          }
          if (secretAttempts === 3) {
            await lateSecret.promise;
          }
          const view = {
            name,
            display_name: body.display_name ?? null,
            source: "local",
            revision: `rev-${secretAttempts}`,
            updated_at: "2026-11-24T01:00:00Z",
          };
          secrets.push(view);
          return reply(200, view);
        },
      },
      createEntityRoute("/proxies", proxies),
      createEntityRoute("/trust-stores", trustStores),
      createEntityRoute("/lookup-providers", createdProviders),
    ]);

    renderLive("/lookups");
    fireEvent.click(await screen.findByRole("button", { name: /New lookup provider/i }));

    const parentDialog = await screen.findByRole("dialog", { name: "New lookup provider" });
    fireEvent.change(within(parentDialog).getByLabelText("Name"), { target: { value: "Threat Intel API" } });
    await chooseOption("Module", "HTTP JSON API (http_json)", parentDialog);
    fireEvent.change(within(parentDialog).getByLabelText("URL template"), {
      target: { value: "https://api.example.net/v1/{domain}" },
    });
    fireEvent.click(within(parentDialog).getByRole("button", { name: /Add header/i }));
    fireEvent.change(within(parentDialog).getByLabelText("Header 1 name"), { target: { value: "X-Tenant" } });
    fireEvent.change(within(parentDialog).getByLabelText("Header 1 value"), { target: { value: "acme" } });

    // 1. Nested secret creation: client validation, server failure, retry, and late dismissal.
    await chooseOption("Insert secret header", "+ Create secret", parentDialog);
    const secretDialog = await screen.findByRole("dialog", { name: "Create secret" });
    fireEvent.change(within(secretDialog).getByLabelText("Display name"), { target: { value: "Intel Token" } });
    fireEvent.click(within(secretDialog).getByRole("button", { name: "Create secret" }));
    expect(await within(secretDialog).findByText("Enter a secret value.")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "PUT" && c.path.startsWith("/secrets/"))).toHaveLength(0);
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/lookup-providers")).toHaveLength(0);

    fireEvent.change(within(secretDialog).getByLabelText("Secret value"), { target: { value: "tok-123" } });
    fireEvent.click(within(secretDialog).getByRole("button", { name: "Create secret" }));
    expect(await within(secretDialog).findByText(/secret write conflict, retry/i)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/lookup-providers")).toHaveLength(0);

    fireEvent.click(within(secretDialog).getByRole("button", { name: "Create secret" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create secret" })).not.toBeInTheDocument());
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("Header 2 name").value).toBe("Authorization");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("Header 2 value").value).toBe(
      "Bearer ${secret:intel-token}",
    );
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/lookup-providers")).toHaveLength(0);

    // Dismiss a pending nested secret creation; late resolution must not append another header.
    await chooseOption("Insert secret header", "+ Create secret", parentDialog);
    const lateSecretDialog = await screen.findByRole("dialog", { name: "Create secret" });
    fireEvent.change(within(lateSecretDialog).getByLabelText("Display name"), { target: { value: "Late Token" } });
    fireEvent.change(within(lateSecretDialog).getByLabelText("Secret value"), { target: { value: "late-val" } });
    fireEvent.click(within(lateSecretDialog).getByRole("button", { name: "Create secret" }));
    await waitFor(() => expect(api.calls.filter((c) => c.method === "PUT" && c.path.startsWith("/secrets/"))).toHaveLength(3));
    fireEvent.click(within(lateSecretDialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create secret" })).not.toBeInTheDocument());
    await settleDeferred(api, "/secrets", () => lateSecret.resolve(undefined), () => {
      expect(secrets).toHaveLength(2);
    });
    expect(within(parentDialog).queryByLabelText("Header 3 name")).not.toBeInTheDocument();

    // 2. Nested proxy creation: cancel then create.
    await chooseOption("Outbound proxy", "+ Create proxy", parentDialog);
    const cancelProxyDialog = await screen.findByRole("dialog", { name: "Create proxy" });
    fireEvent.click(within(cancelProxyDialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create proxy" })).not.toBeInTheDocument());

    await chooseOption("Outbound proxy", "+ Create proxy", parentDialog);
    const proxyDialog = await screen.findByRole("dialog", { name: "Create proxy" });
    fireEvent.change(within(proxyDialog).getByLabelText("Name"), { target: { value: "Lookup Proxy" } });
    fireEvent.change(within(proxyDialog).getByLabelText("IP address and port"), { target: { value: "192.0.2.30:3128" } });
    fireEvent.click(within(proxyDialog).getByRole("button", { name: "Create proxy" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create proxy" })).not.toBeInTheDocument());
    expect(within(parentDialog).getByRole("combobox", { name: "Outbound proxy" })).toHaveTextContent("Lookup Proxy");
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/lookup-providers")).toHaveLength(0);

    // 3. Nested trust store creation.
    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    const storeDialog = await screen.findByRole("dialog", { name: "Create trust store" });
    fireEvent.change(within(storeDialog).getByLabelText("Name"), { target: { value: "Lookup CA" } });
    fireEvent.click(within(storeDialog).getByRole("button", { name: "Create trust store" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(within(parentDialog).getByRole("combobox", { name: "Trust store" })).toHaveTextContent("Lookup CA");

    // Draft preserved and zero parent writes before explicit Create provider.
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Threat Intel API");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("URL template").value).toBe(
      "https://api.example.net/v1/{domain}",
    );
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("Header 1 name").value).toBe("X-Tenant");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("Header 1 value").value).toBe("acme");
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/lookup-providers")).toHaveLength(0);

    // Explicit parent submit sends exactly one POST /lookup-providers with all three new dependencies.
    fireEvent.click(within(parentDialog).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(createdProviders).toHaveLength(1));
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/lookup-providers")).toHaveLength(1);
    expect(createdProviders[0]).toMatchObject({
      id: "threat-intel-api",
      name: "Threat Intel API",
      module: "http_json",
      proxy: "lookup-proxy",
      trust_store: "lookup-ca",
      config: {
        method: "GET",
        url: "https://api.example.net/v1/{domain}",
        headers: {
          "X-Tenant": "acme",
          Authorization: "Bearer ${secret:intel-token}",
        },
      },
    });
  });

  it("does not submit a dirty inline-edit Settings form when creating a nested trust store", async () => {
    const trustStores: Record<string, unknown>[] = [];
    const savedUpstreams: Record<string, unknown>[] = [];

    const api = mockApi([
      { method: "GET", path: "/upstreams", body: { items: [CORP_DOT_UPSTREAM], next_cursor: null } },
      { method: "GET", path: "/upstreams/presets", body: [] },
      listRoute("/trust-stores", trustStores),
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/upstreams/u-dot/health",
        body: { upstream_id: "u-dot", sender: "core", sender_name: "Core", online: true, paths: [] },
      },
      resolvedUpstreamRoute(CORP_DOT_UPSTREAM),
      createEntityRoute("/trust-stores", trustStores),
      updateEntityRoute("/upstreams/u-dot", "u-dot", savedUpstreams),
    ]);

    renderLive("/upstreams/u-dot/settings");
    const nameInput = await screen.findByLabelText("Name");
    fireEvent.change(nameInput, { target: { value: "Corp DoT Updated" } });

    await chooseOption("Trust store", "+ Create trust store");
    const childDialog = await screen.findByRole("dialog", { name: "Create trust store" });
    fireEvent.change(within(childDialog).getByLabelText("Name"), { target: { value: "Edit CA" } });
    fireEvent.click(within(childDialog).getByRole("button", { name: "Create trust store" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());

    // Parent inline-edit form remains dirty and unsaved until explicit Apply Changes.
    expect(api.calls.filter((c) => c.method === "PUT" && c.path === "/upstreams/u-dot")).toHaveLength(0);
    expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("Corp DoT Updated");
    expect(screen.getByRole("combobox", { name: "Trust store" })).toHaveTextContent("Edit CA");

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(savedUpstreams).toHaveLength(1));
    expect(api.calls.filter((c) => c.method === "PUT" && c.path === "/upstreams/u-dot")).toHaveLength(1);
    expect(savedUpstreams[0]).toMatchObject({
      id: "u-dot",
      name: "Corp DoT Updated",
      trust_store: "edit-ca",
    });
  });

  function clickTopBackdrop() {
    const backdrops = Array.from(document.querySelectorAll<HTMLElement>(".scrim"));
    const top = backdrops.at(-1);
    expect(top).toBeTruthy();
    if (!top) return;
    fireEvent.pointerDown(top, { button: 0, pointerType: "mouse" });
    fireEvent.mouseDown(top, { button: 0 });
    fireEvent.pointerUp(top, { button: 0, pointerType: "mouse" });
    fireEvent.mouseUp(top, { button: 0 });
    fireEvent.click(top);
  }

  it("protects dirty trust store drafts on Escape, Close, and backdrop while leaving clean dismissal, Cancel, and submit straightforward", async () => {
    const trustStores: Record<string, unknown>[] = [];
    const api = mockApi([
      { method: "GET", path: "/upstreams", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstreams/presets", body: [] },
      listRoute("/trust-stores", trustStores),
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/trust-stores",
        refuses: true,
        body: () => reply(422, { error: { code: "invalid", message: "invalid certificate bundle" } }),
      },
    ]);

    renderLive("/upstreams");
    fireEvent.click(await screen.findByRole("button", { name: /New upstream/i }));
    const parentDialog = await screen.findByRole("dialog", { name: "New upstream" });
    fireEvent.change(within(parentDialog).getByLabelText("Name"), { target: { value: "Parent DoT" } });
    const trustTrigger = within(parentDialog).getByRole("combobox", { name: "Trust store" });

    // Clean child form dismisses immediately on Escape, Close, and backdrop even when the parent has edits.
    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    const cleanEsc = await screen.findByRole("dialog", { name: "Create trust store" });
    fireEvent.keyDown(cleanEsc, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(screen.queryByRole("alertdialog", { name: "Discard unsaved changes?" })).not.toBeInTheDocument();
    expect(document.activeElement).toBe(trustTrigger);

    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    const cleanClose = await screen.findByRole("dialog", { name: "Create trust store" });
    fireEvent.click(within(cleanClose).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(screen.queryByRole("alertdialog", { name: "Discard unsaved changes?" })).not.toBeInTheDocument();
    expect(document.activeElement).toBe(trustTrigger);

    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    await screen.findByRole("dialog", { name: "Create trust store" });
    clickTopBackdrop();
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(screen.queryByRole("alertdialog", { name: "Discard unsaved changes?" })).not.toBeInTheDocument();
    expect(screen.getByRole("dialog", { name: "New upstream" })).toBeInTheDocument();
    expect(document.activeElement).toBe(trustTrigger);

    // Reverting edits back to initial state makes incidental dismissal clean again.
    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    const revertedChild = await screen.findByRole("dialog", { name: "Create trust store" });
    fireEvent.change(within(revertedChild).getByLabelText("Name"), { target: { value: "Temporary CA" } });
    fireEvent.change(within(revertedChild).getByLabelText("Name"), { target: { value: "" } });
    fireEvent.keyDown(revertedChild, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(document.activeElement).toBe(trustTrigger);

    // Dirty child form prompts on Escape, Close, and backdrop, including after a failed save.
    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    const dirtyChild = await screen.findByRole("dialog", { name: "Create trust store" });
    const nameInput = within(dirtyChild).getByLabelText<HTMLInputElement>("Name");
    nameInput.focus();
    fireEvent.change(nameInput, { target: { value: "Draft CA" } });
    fireEvent.change(within(dirtyChild).getByLabelText("Additional CA certificates (PEM)"), {
      target: { value: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----" },
    });

    // Trigger a failed server save; child stays dirty and keeps the error.
    fireEvent.click(within(dirtyChild).getByRole("button", { name: "Create trust store" }));
    expect(await within(dirtyChild).findByText(/invalid certificate bundle/i)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/trust-stores")).toHaveLength(1);

    // 1. Escape -> Keep editing restores focus inside the child and preserves inputs + error.
    nameInput.focus();
    fireEvent.keyDown(nameInput, { key: "Escape" });
    const prompt1 = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(prompt1).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
    expect(screen.getByRole("dialog", { name: "Create trust store" })).toBeInTheDocument();
    expect(within(dirtyChild).getByLabelText<HTMLInputElement>("Name").value).toBe("Draft CA");
    expect(within(dirtyChild).getByText(/invalid certificate bundle/i)).toBeInTheDocument();
    expect(dirtyChild.contains(document.activeElement)).toBe(true);

    // 2. Close button -> Escape on discard prompt keeps editing.
    fireEvent.click(within(dirtyChild).getByRole("button", { name: "Close" }));
    const prompt2 = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.keyDown(prompt2, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
    expect(screen.getByRole("dialog", { name: "Create trust store" })).toBeInTheDocument();
    expect(within(dirtyChild).getByLabelText<HTMLInputElement>("Name").value).toBe("Draft CA");

    // 3. Backdrop click -> Keep editing keeps child open, then Backdrop -> Discard changes closes child and restores parent focus.
    clickTopBackdrop();
    const prompt3 = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(prompt3).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
    expect(screen.getByRole("dialog", { name: "Create trust store" })).toBeInTheDocument();

    clickTopBackdrop();
    const prompt4 = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(prompt4).getByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(screen.getByRole("dialog", { name: "New upstream" })).toBeInTheDocument();
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Parent DoT");
    expect(within(parentDialog).getByRole("combobox", { name: "Trust store" })).toHaveTextContent("Public roots (Mozilla)");
    expect(document.activeElement).toBe(trustTrigger);
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstreams")).toHaveLength(0);

    // Explicit Cancel on a dirty child closes directly without prompting and restores parent focus.
    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    const cancelDirty = await screen.findByRole("dialog", { name: "Create trust store" });
    fireEvent.change(within(cancelDirty).getByLabelText("Name"), { target: { value: "Explicit Cancel CA" } });
    fireEvent.click(within(cancelDirty).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(document.activeElement).toBe(trustTrigger);
  });

  it("closes both dialogs and selects the new dependency when an in-flight submit succeeds while the discard prompt is open", async () => {
    const trustStores: Record<string, unknown>[] = [];
    const pendingCreate = deferred<unknown>();

    const api = mockApi([
      { method: "GET", path: "/upstreams", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstreams/presets", body: [] },
      listRoute("/trust-stores", trustStores),
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/trust-stores",
        body: async (c: Call) => {
          const body = c.body as Record<string, unknown>;
          await pendingCreate.promise;
          trustStores.push(body);
          return reply(201, { id: body.id, entity: body, warnings: [] });
        },
      },
    ]);

    renderLive("/upstreams");
    fireEvent.click(await screen.findByRole("button", { name: /New upstream/i }));
    const parentDialog = await screen.findByRole("dialog", { name: "New upstream" });
    const trustTrigger = within(parentDialog).getByRole("combobox", { name: "Trust store" });

    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    const childDialog = await screen.findByRole("dialog", { name: "Create trust store" });
    fireEvent.change(within(childDialog).getByLabelText("Name"), { target: { value: "Raced CA" } });
    fireEvent.click(within(childDialog).getByRole("button", { name: "Create trust store" }));
    await waitFor(() => expect(api.calls.filter((c) => c.method === "POST" && c.path === "/trust-stores")).toHaveLength(1));

    // Open discard prompt while the create request is still in flight, then let the save succeed.
    fireEvent.keyDown(childDialog, { key: "Escape" });
    expect(await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" })).toBeInTheDocument();

    await settleDeferred(api, "/trust-stores", () => pendingCreate.resolve(undefined));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(within(parentDialog).getByRole("combobox", { name: "Trust store" })).toHaveTextContent("Raced CA");
    expect(document.activeElement).toBe(trustTrigger);
  });

  it("isolates two-level nested proxy dismissal inside a nested upstream group and guards zone group creation", async () => {
    const groups: Record<string, unknown>[] = [];
    mockApi([
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-modules", body: [] },
      listRoute("/upstream-groups", groups),
      { method: "GET", path: "/upstream-groups/presets", body: [] },
      { method: "GET", path: "/upstreams", body: { items: [CORP_DOT_UPSTREAM], next_cursor: null } },
      { method: "GET", path: "/proxies", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/lookups");
    fireEvent.click(await screen.findByRole("button", { name: /New lookup provider/i }));
    const lookupDialog = await screen.findByRole("dialog", { name: "New lookup provider" });
    await chooseOption("Module", "HTTP JSON API (http_json)", lookupDialog);

    await chooseOption("DNS group", "+ Create upstream group", lookupDialog);
    const groupDialog = await screen.findByRole("dialog", { name: "Create upstream group" });
    fireEvent.change(within(groupDialog).getByLabelText("Name"), { target: { value: "Outer Group" } });
    await chooseOption("Add upstream", "Corp DoT (DOT · 198.51.100.10:853)", groupDialog);

    // Open a second-level nested proxy dialog inside the nested upstream group dialog.
    const innerProxyTrigger = within(groupDialog).getByRole("combobox", { name: "Outbound proxy" });
    await chooseOption("Outbound proxy", "+ Create proxy", groupDialog);
    const proxyDialog = await screen.findByRole("dialog", { name: "Create proxy" });
    fireEvent.change(within(proxyDialog).getByLabelText("Name"), { target: { value: "Inner Proxy" } });

    // Escape on inner proxy prompts only for the proxy and leaves the group dialog untouched.
    fireEvent.keyDown(proxyDialog, { key: "Escape" });
    const innerPrompt1 = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(innerPrompt1).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
    expect(within(proxyDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Inner Proxy");

    // Backdrop click on inner proxy -> Discard changes closes only Create proxy, leaving Outer Group intact.
    clickTopBackdrop();
    const innerPrompt2 = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(innerPrompt2).getByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create proxy" })).not.toBeInTheDocument());
    expect(screen.getByRole("dialog", { name: "Create upstream group" })).toBeInTheDocument();
    expect(within(groupDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Outer Group");
    expect(document.activeElement).toBe(innerProxyTrigger);
  });

  it("protects a dirty New upstream group dialog opened from a forward zone draft", async () => {
    mockApi([
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstream-groups/presets", body: [] },
      { method: "GET", path: "/upstreams", body: { items: [CORP_DOT_UPSTREAM], next_cursor: null } },
      { method: "GET", path: "/proxies", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/new/zones");
    const zoneInput = await screen.findByLabelText("DNS zone");
    fireEvent.change(zoneInput, { target: { value: "corp.internal" } });

    await chooseOption("Upstream group", "+ Create upstream group");
    const groupDialog = await screen.findByRole("dialog", { name: "New upstream group" });
    fireEvent.change(within(groupDialog).getByLabelText("Name"), { target: { value: "Zone Group" } });

    fireEvent.keyDown(groupDialog, { key: "Escape" });
    const prompt = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(prompt).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
    expect(within(groupDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Zone Group");

    fireEvent.click(within(groupDialog).getByRole("button", { name: "Close dialog" }));
    const prompt2 = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(prompt2).getByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New upstream group" })).not.toBeInTheDocument());
    expect(screen.getByLabelText<HTMLInputElement>("DNS zone").value).toBe("corp.internal");
  });

  it("protects dirty nested secret, proxy, and upstream group dialogs and leaves clean or successful flows unprompted", async () => {
    const secrets: Record<string, unknown>[] = [];
    const proxies: Record<string, unknown>[] = [];
    const groups: Record<string, unknown>[] = [];

    mockApi([
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-modules", body: [] },
      listRoute("/upstream-groups", groups),
      { method: "GET", path: "/upstream-groups/presets", body: [] },
      { method: "GET", path: "/upstreams", body: { items: [CORP_DOT_UPSTREAM], next_cursor: null } },
      listRoute("/proxies", proxies),
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      listRoute("/secrets", secrets),
      { method: "GET", path: "/trust-stores", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      {
        method: "PUT",
        path: /^\/secrets\/[^/]+$/,
        refuses: true,
        body: () => reply(500, { error: { code: "internal", message: "secret save failed" } }),
      },
      createEntityRoute("/proxies", proxies),
      createEntityRoute("/upstream-groups", groups),
    ]);

    renderLive("/lookups");
    fireEvent.click(await screen.findByRole("button", { name: /New lookup provider/i }));
    const parentDialog = await screen.findByRole("dialog", { name: "New lookup provider" });
    fireEvent.change(within(parentDialog).getByLabelText("Name"), { target: { value: "Intel API" } });
    await chooseOption("Module", "HTTP JSON API (http_json)", parentDialog);

    // 1. Secret flow: dirty + failed save -> Escape prompts -> Keep editing -> Close -> Discard changes.
    const secretTrigger = within(parentDialog).getByRole("combobox", { name: "Insert secret header" });
    await chooseOption("Insert secret header", "+ Create secret", parentDialog);
    const secretDialog = await screen.findByRole("dialog", { name: "Create secret" });
    fireEvent.change(within(secretDialog).getByLabelText("Display name"), { target: { value: "API Key" } });
    fireEvent.change(within(secretDialog).getByLabelText("Secret value"), { target: { value: "s3cr3t" } });
    fireEvent.click(within(secretDialog).getByRole("button", { name: "Create secret" }));
    expect(await within(secretDialog).findByText(/secret save failed/i)).toBeInTheDocument();

    fireEvent.keyDown(secretDialog, { key: "Escape" });
    const secretPrompt1 = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(secretPrompt1).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
    expect(within(secretDialog).getByLabelText<HTMLInputElement>("Display name").value).toBe("API Key");

    fireEvent.click(within(secretDialog).getByRole("button", { name: "Close" }));
    const secretPrompt2 = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(secretPrompt2).getByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create secret" })).not.toBeInTheDocument());
    expect(document.activeElement).toBe(secretTrigger);

    // 2. Proxy flow: dirty -> backdrop prompts -> Discard changes; then clean -> Escape closes directly.
    const proxyTrigger = within(parentDialog).getByRole("combobox", { name: "Outbound proxy" });
    await chooseOption("Outbound proxy", "+ Create proxy", parentDialog);
    const proxyDialog = await screen.findByRole("dialog", { name: "Create proxy" });
    fireEvent.change(within(proxyDialog).getByLabelText("Name"), { target: { value: "Draft Proxy" } });
    clickTopBackdrop();
    const proxyPrompt = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(proxyPrompt).getByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create proxy" })).not.toBeInTheDocument());
    expect(document.activeElement).toBe(proxyTrigger);

    await chooseOption("Outbound proxy", "+ Create proxy", parentDialog);
    const cleanProxy = await screen.findByRole("dialog", { name: "Create proxy" });
    fireEvent.keyDown(cleanProxy, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create proxy" })).not.toBeInTheDocument());
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();

    // 3. Upstream group flow: clean Escape closes directly; dirty Escape prompts -> Keep editing -> successful submit closes without prompt.
    const groupTrigger = within(parentDialog).getByRole("combobox", { name: "DNS group" });
    await chooseOption("DNS group", "+ Create upstream group", parentDialog);
    const cleanGroup = await screen.findByRole("dialog", { name: "Create upstream group" });
    fireEvent.keyDown(cleanGroup, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create upstream group" })).not.toBeInTheDocument());
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(document.activeElement).toBe(groupTrigger);

    await chooseOption("DNS group", "+ Create upstream group", parentDialog);
    const dirtyGroup = await screen.findByRole("dialog", { name: "Create upstream group" });
    fireEvent.change(within(dirtyGroup).getByLabelText("Name"), { target: { value: "Lookup DoT" } });
    await chooseOption("Add upstream", "Corp DoT (DOT · 198.51.100.10:853)", dirtyGroup);
    fireEvent.keyDown(dirtyGroup, { key: "Escape" });
    const groupPrompt = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(groupPrompt).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
    expect(within(dirtyGroup).getByLabelText<HTMLInputElement>("Name").value).toBe("Lookup DoT");

    fireEvent.click(within(dirtyGroup).getByRole("button", { name: "Create upstream group" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create upstream group" })).not.toBeInTheDocument());
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(within(parentDialog).getByRole("combobox", { name: "DNS group" })).toHaveTextContent("Lookup DoT");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Intel API");
    expect(document.activeElement).toBe(groupTrigger);
  });
});
