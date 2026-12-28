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
      {
        method: "POST",
        path: "/lookup-modules/http_json/resolve",
        body: (c: Call) => {
          const b = (c.body as Record<string, unknown> | undefined) ?? {};
          return { stored: b, inherited: {}, effective: b, provenance: {}, layers: [] };
        },
      },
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
    fireEvent.change(within(parentDialog).getByLabelText("Verdict JSONPath"), {
      target: { value: "$.risk_score" },
    });
    fireEvent.change(within(parentDialog).getByLabelText("Block condition"), {
      target: { value: ">= 7.0" },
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
    expect(String(createdProviders[0]?.id)).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
    );
    expect(createdProviders[0]).toMatchObject({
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
    const groupDialog = await screen.findByRole("dialog", { name: "Create upstream group" });
    fireEvent.change(within(groupDialog).getByLabelText("Name"), { target: { value: "Zone Group" } });

    fireEvent.keyDown(groupDialog, { key: "Escape" });
    const prompt = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(prompt).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
    expect(within(groupDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Zone Group");

    fireEvent.click(within(groupDialog).getByRole("button", { name: "Close" }));
    const prompt2 = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(prompt2).getByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create upstream group" })).not.toBeInTheDocument());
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

  it("supports complete nested proxy creation with edgesRequired default, mTLS, stacked secret/store dialogs, field errors, and save warnings", async () => {
    const secrets: Record<string, unknown>[] = [];
    const trustStores: Record<string, unknown>[] = [];
    const proxies: Record<string, unknown>[] = [];
    let proxyPostAttempts = 0;

    const syncProvider = {
      id: "sync-http",
      name: "Sync Threat API",
      module: "http_json",
      config: {
        method: "GET",
        url: "https://intel.example.net/v1/{domain}",
        verdict: { path: "$.score", block_if: ">= 8" },
      },
    };

    const api = mockApi([
      { method: "GET", path: "/lookup-providers", pure: true, body: { items: [syncProvider], next_cursor: null } },
      { method: "GET", path: "/lookup-providers/sync-http", pure: true, body: syncProvider },
      {
        method: "GET",
        path: "/lookup-providers/sync-http/resolved",
        body: { stored: syncProvider, inherited: {}, effective: syncProvider, provenance: {}, layers: [] },
      },
      {
        method: "GET",
        path: "/lookup-providers/sync-http/status",
        body: {
          provider: "sync-http",
          module: "http_json",
          state: "active",
          cache_generation: "g1",
          flush_state: "confirmed",
          flush_history: [],
          verdicts: 0,
          blocks: 0,
          queue: 0,
          instances: [],
          open_alerts: [],
        },
      },
      { method: "GET", path: "/lookup-modules", body: [] },
      {
        method: "GET",
        path: "/profiles",
        pure: true,
        body: {
          items: [
            {
              id: "default",
              name: "Default",
              upstream_group: "g-cf",
              lookup_providers: [{ provider: "sync-http", timing: "before_answer" }],
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/edges",
        pure: true,
        body: {
          items: [{ id: "gw-1", name: "Office gateway", status: { online: true } }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/upstreams", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      listRoute("/proxies", proxies),
      listRoute("/secrets", secrets),
      listRoute("/trust-stores", trustStores),
      {
        method: "PUT",
        path: /^\/secrets\/[^/]+$/,
        body: (c: Call) => {
          const name = decodeURIComponent(c.path.slice("/secrets/".length));
          const body = c.body as Record<string, unknown>;
          const view = {
            name,
            display_name: body.display_name ?? null,
            source: "local",
            writable: true,
            has_value: true,
            revision: "rev-1",
            updated_at: "2026-12-20T00:00:00Z",
          };
          secrets.push(view);
          return reply(200, view);
        },
      },
      createEntityRoute("/trust-stores", trustStores),
      {
        method: "POST",
        path: "/proxies",
        refuses: true,
        body: (c: Call) => {
          proxyPostAttempts += 1;
          const body = c.body as Record<string, unknown>;
          if (proxyPostAttempts === 1) {
            return reply(422, {
              error: {
                code: "validation",
                message: "Core refused the values.",
                issues: [
                  {
                    severity: "error",
                    entity: "proxy",
                    id: String(body.id),
                    field: "tls_server_name",
                    code: "bad_tls_server_name",
                    message: "TLS server name must be a valid DNS hostname.",
                  },
                  {
                    severity: "error",
                    entity: "proxy",
                    id: String(body.id),
                    field: "authentication.client_certificate",
                    code: "bad_client_certificate",
                    message: "Client certificate failed X.509 decode.",
                  },
                ],
              },
            });
          }
          proxies.push(body);
          return reply(201, {
            id: body.id,
            entity: body,
            warnings: [
              {
                severity: "warning",
                entity: "proxy",
                id: String(body.id),
                field: "authentication.client_key_secret",
                code: "secret_missing",
                message: 'Proxy secret "relay-key" has no local value.',
              },
            ],
          });
        },
      },
    ]);

    renderLive("/lookups/sync-http/settings");
    await screen.findByRole("combobox", { name: "Outbound proxy" });

    // Open nested proxy creation for a sync lookup provider (coreRequired + edgesRequired).
    await chooseOption("Outbound proxy", "+ Create proxy");
    const proxyDialog = await screen.findByRole("dialog", { name: "Create proxy" });

    // Core reachability is visibly explained as required without hiding scope, and gateway access defaults to All gateways.
    expect(within(proxyDialog).queryByRole("switch", { name: "Reachable from Core" })).not.toBeInTheDocument();
    expect(within(proxyDialog).getByText(/required because Picket Core uses this route/i)).toBeInTheDocument();
    expect(within(proxyDialog).getByRole("combobox", { name: "Gateway access" })).toHaveTextContent("All gateways");
    expect(within(proxyDialog).getByText(/Gateways need access for this route/i)).toBeInTheDocument();

    // Admin can inspect selected gateways and switch back to All gateways.
    await chooseOption("Gateway access", "Selected gateways", proxyDialog);
    fireEvent.click(await within(proxyDialog).findByRole("combobox", { name: "Gateways" }));
    expect(await screen.findByRole("option", { name: "Office gateway" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    await chooseOption("Gateway access", "All gateways", proxyDialog);

    // Switch to mTLS tunnel and submit empty to verify structured client validation beside each field.
    await chooseOption("Protocol", "mTLS tunnel", proxyDialog);
    fireEvent.click(within(proxyDialog).getByRole("button", { name: "Create proxy" }));
    expect(await within(proxyDialog).findByText("Enter a proxy name.", { selector: ".field-error" })).toBeInTheDocument();
    expect(within(proxyDialog).getByText(/Proxy ID must start/i, { selector: ".field-error" })).toBeInTheDocument();
    expect(within(proxyDialog).getByText(/Enter an IP address and port/i, { selector: ".field-error" })).toBeInTheDocument();
    expect(within(proxyDialog).getByText(/Paste the PEM client certificate/i, { selector: ".field-error" })).toBeInTheDocument();
    expect(within(proxyDialog).getByText(/Select a secret holding the mTLS client private key/i, { selector: ".field-error" })).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/proxies")).toHaveLength(0);

    // Editing fields clears obsolete field errors immediately.
    fireEvent.change(within(proxyDialog).getByLabelText("Name"), { target: { value: "Relay Proxy" } });
    expect(within(proxyDialog).queryByText("Enter a proxy name.")).not.toBeInTheDocument();
    fireEvent.change(within(proxyDialog).getByLabelText("IP address and port"), { target: { value: "192.0.2.50:8443" } });
    expect(within(proxyDialog).queryByText(/Enter an IP address and port/i)).not.toBeInTheDocument();
    fireEvent.change(within(proxyDialog).getByLabelText("Client certificate (PEM)"), {
      target: { value: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n" },
    });
    expect(within(proxyDialog).queryByText(/Paste the PEM client certificate/i)).not.toBeInTheDocument();
    fireEvent.change(within(proxyDialog).getByLabelText("TLS server name"), { target: { value: "bad host" } });

    // Stacked nested secret creation inside Create proxy preserves outer proxy draft.
    await chooseOption("Client private key", "+ Create secret", proxyDialog);
    const secretDialog = await screen.findByRole("dialog", { name: "Create secret" });
    fireEvent.change(within(secretDialog).getByLabelText("Display name"), { target: { value: "Relay Key" } });
    fireEvent.change(within(secretDialog).getByLabelText("Secret value"), { target: { value: "pem-key" } });
    fireEvent.click(within(secretDialog).getByRole("button", { name: "Create secret" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create secret" })).not.toBeInTheDocument());
    expect(within(proxyDialog).getByRole("combobox", { name: "Client private key" })).toHaveTextContent("Relay Key");

    // Stacked nested trust store creation inside Create proxy also preserves outer draft.
    await chooseOption("Trust store", "+ Create trust store", proxyDialog);
    const storeDialog = await screen.findByRole("dialog", { name: "Create trust store" });
    fireEvent.change(within(storeDialog).getByLabelText("Name"), { target: { value: "Relay CA" } });
    fireEvent.click(within(storeDialog).getByRole("button", { name: "Create trust store" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(within(proxyDialog).getByRole("combobox", { name: "Trust store" })).toHaveTextContent("Relay CA");
    expect(within(proxyDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Relay Proxy");

    // Server 422 with multiple issues maps every issue beside its field.
    fireEvent.click(within(proxyDialog).getByRole("button", { name: "Create proxy" }));
    expect(
      await within(proxyDialog).findByText("TLS server name must be a valid DNS hostname.", { selector: ".field-error" }),
    ).toBeInTheDocument();
    expect(
      within(proxyDialog).getByText("Client certificate failed X.509 decode.", { selector: ".field-error" }),
    ).toBeInTheDocument();

    // Fixing TLS server name clears its field error, and retry succeeds with Core's warning shown.
    fireEvent.change(within(proxyDialog).getByLabelText("TLS server name"), { target: { value: "relay.corp.example" } });
    expect(within(proxyDialog).queryByText("TLS server name must be a valid DNS hostname.")).not.toBeInTheDocument();
    fireEvent.click(within(proxyDialog).getByRole("button", { name: "Create proxy" }));

    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create proxy" })).not.toBeInTheDocument());
    expect(await screen.findByText('Proxy "Relay Proxy" saved with a warning')).toBeInTheDocument();
    expect(screen.getByText(/has no local value/i)).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Outbound proxy" })).toHaveTextContent("Relay Proxy");
    expect(proxies).toHaveLength(1);
    expect(proxies[0]).toMatchObject({
      id: "relay-proxy",
      name: "Relay Proxy",
      protocol: "mtls_tunnel",
      address: "192.0.2.50:8443",
      reachable_from: { core: true, edges: "all" },
      tls_server_name: "relay.corp.example",
      trust_store: "relay-ca",
      authentication: {
        client_certificate: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        client_key_secret: "${secret:relay-key}",
      },
    });
  });

  it("warns about unencrypted proxy credentials for plain HTTP and SOCKS5 in both standalone and nested editors", async () => {
    mockApi([
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/sqs-queues", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
    ]);

    // 1. Standalone New proxy inspector (/new/proxies).
    const first = renderLive("/new/proxies");
    await screen.findByLabelText("Name");
    expect(screen.queryByText("Unencrypted proxy credentials")).not.toBeInTheDocument();

    // HTTPS with auth does NOT warn.
    await chooseOption("Authentication", "Username and secret password");
    expect(screen.queryByText("Unencrypted proxy credentials")).not.toBeInTheDocument();

    // Plain HTTP with plain username auth warns immediately.
    await chooseOption("Protocol", "HTTP");
    expect(await screen.findByText("Unencrypted proxy credentials")).toBeInTheDocument();
    expect(screen.getByText(/Plain HTTP does not encrypt the connection to the proxy/i)).toBeInTheDocument();

    // Structured validation for basic username colon + missing password secret + unreachable_from.
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Plain Auth" } });
    fireEvent.change(screen.getByLabelText("IP address and port"), { target: { value: "192.0.2.15:3128" } });
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "bad:user" } });
    fireEvent.click(screen.getByRole("switch", { name: "Reachable from Core" }));
    fireEvent.click(screen.getByRole("button", { name: "Create proxy" }));
    expect(
      await screen.findByText(/Basic proxy authentication forbids colons/i, { selector: ".field-error" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Select a secret holding the proxy password/i, { selector: ".field-error" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Allow Core or at least one gateway to reach this proxy/i, { selector: ".field-error" }),
    ).toBeInTheDocument();

    // Switching protocol clears obsolete auth errors; secret username auth on SOCKS5 also warns.
    await chooseOption("Authentication", "Secret username and secret password");
    expect(screen.queryByText(/Basic proxy authentication forbids colons/i)).not.toBeInTheDocument();
    await chooseOption("Protocol", "SOCKS5");
    expect(screen.getByText("Unencrypted proxy credentials")).toBeInTheDocument();
    expect(screen.getByText(/SOCKS5 does not encrypt the connection to the proxy/i)).toBeInTheDocument();

    // Switching to mTLS tunnel clears the warning immediately.
    await chooseOption("Protocol", "mTLS tunnel");
    expect(screen.queryByText("Unencrypted proxy credentials")).not.toBeInTheDocument();

    // Switching back to SOCKS5 restores it; switching auth to No authentication clears it.
    await chooseOption("Protocol", "SOCKS5");
    expect(screen.getByText("Unencrypted proxy credentials")).toBeInTheDocument();
    await chooseOption("Authentication", "No authentication");
    expect(screen.queryByText("Unencrypted proxy credentials")).not.toBeInTheDocument();

    // Re-enable auth on HTTP, then switch to HTTPS -> clears immediately.
    await chooseOption("Protocol", "HTTP");
    await chooseOption("Authentication", "Username and secret password");
    expect(screen.getByText("Unencrypted proxy credentials")).toBeInTheDocument();
    await chooseOption("Protocol", "HTTPS");
    expect(screen.queryByText("Unencrypted proxy credentials")).not.toBeInTheDocument();
    first.unmount();

    // 2. Nested Create proxy dialog inside New SQS queue.
    renderLive("/new/queues");
    await screen.findByRole("combobox", { name: "Proxy" });
    await chooseOption("Proxy", "+ Create proxy");
    const nestedProxyDialog = await screen.findByRole("dialog", { name: "Create proxy" });

    expect(within(nestedProxyDialog).queryByText("Unencrypted proxy credentials")).not.toBeInTheDocument();
    await chooseOption("Protocol", "HTTP", nestedProxyDialog);
    await chooseOption("Authentication", "Username and secret password", nestedProxyDialog);
    expect(within(nestedProxyDialog).getByText("Unencrypted proxy credentials")).toBeInTheDocument();

    await chooseOption("Protocol", "SOCKS5", nestedProxyDialog);
    expect(within(nestedProxyDialog).getByText("Unencrypted proxy credentials")).toBeInTheDocument();

    await chooseOption("Protocol", "HTTPS", nestedProxyDialog);
    expect(within(nestedProxyDialog).queryByText("Unencrypted proxy credentials")).not.toBeInTheDocument();

    await chooseOption("Protocol", "HTTP", nestedProxyDialog);
    expect(within(nestedProxyDialog).getByText("Unencrypted proxy credentials")).toBeInTheDocument();
    await chooseOption("Authentication", "No authentication", nestedProxyDialog);
    expect(within(nestedProxyDialog).queryByText("Unencrypted proxy credentials")).not.toBeInTheDocument();
  });

  it("keeps unavailable and missing gateways visible and removable, retries edge loading, and surfaces standalone save warnings", async () => {
    let edgesFail = true;
    let storedProxy: Record<string, unknown> = {
      id: "px-sel",
      name: "Selected Proxy",
      protocol: "https",
      address: "192.0.2.40:443",
      reachable_from: { core: true, edges: ["gw-live", "gw-gone"] },
    };
    const proxies: Record<string, unknown>[] = [storedProxy];
    let lastPutBody: Record<string, unknown> | undefined;

    mockApi([
      { method: "GET", path: "/proxies", pure: true, body: () => ({ items: proxies, next_cursor: null }) },
      { method: "GET", path: "/proxies/px-sel", pure: true, body: () => storedProxy },
      { method: "GET", path: "/secrets", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      {
        method: "GET",
        path: "/edges",
        refuses: true,
        body: () => {
          if (edgesFail) {
            return reply(500, { error: { code: "internal", message: "edges database unavailable" } });
          }
          return { items: [{ id: "gw-live", name: "Live Gateway", status: { online: true } }], next_cursor: null };
        },
      },
      {
        method: "PUT",
        path: "/proxies/px-sel",
        body: (c: Call) => {
          lastPutBody = c.body as Record<string, unknown>;
          storedProxy = lastPutBody;
          proxies[0] = storedProxy;
          return {
            id: "px-sel",
            entity: storedProxy,
            warnings: [
              {
                severity: "warning",
                entity: "proxy",
                id: "px-sel",
                field: "reachable_from.edges",
                code: "unknown_edge",
                message: 'reachable_from names no edge "gw-gone"',
              },
            ],
          };
        },
      },
      {
        method: "POST",
        path: "/proxies",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          proxies.push(body);
          return reply(201, {
            id: body.id,
            entity: body,
            warnings: [
              {
                severity: "warning",
                entity: "proxy",
                id: String(body.id),
                field: "authentication.password_secret",
                code: "secret_missing",
                message: 'Proxy secret "empty-pass" has no local value.',
              },
            ],
          });
        },
      },
    ]);

    renderLive("/proxies/px-sel/settings");
    // While /edges fails, show warning with Retry and keep both selected edges visible as unavailable.
    expect(await screen.findByText("Could not load gateways")).toBeInTheDocument();
    const gateways = screen.getByRole("combobox", { name: "Gateways" });
    expect(gateways).toHaveTextContent("gw-live (unavailable)");
    expect(gateways).toHaveTextContent("gw-gone (unavailable)");

    // Retry loading gateways -> gw-live resolves to Live Gateway, gw-gone stays visible as (missing).
    edgesFail = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(gateways).toHaveTextContent("Live Gateway"));
    expect(screen.queryByText("Could not load gateways")).not.toBeInTheDocument();

    // Deselect missing gateway and save -> PUT drops gw-gone and surfaces persistent save warning banner.
    fireEvent.click(gateways);
    const missingGateway = await screen.findByRole("option", { name: "gw-gone (missing)" });
    expect(missingGateway).toHaveAttribute("aria-selected", "true");
    fireEvent.click(missingGateway);
    expect(screen.queryByRole("option", { name: "gw-gone (missing)" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    expect(gateways).toHaveTextContent(/^Live Gateway$/);
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(await screen.findByText(/^Proxy ".*" saved with a warning$/)).toBeInTheDocument();
    expect(screen.getByText(/reachable_from names no edge "gw-gone"/i)).toBeInTheDocument();
    expect(lastPutBody).toMatchObject({
      id: "px-sel",
      reachable_from: { core: true, edges: ["gw-live"] },
    });

    // Dismissing the warning banner clears it.
    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText(/^Proxy ".*" saved with a warning$/)).not.toBeInTheDocument();

    // Standalone creation with warnings carries the persistent banner onto the created proxy inspector.
    fireEvent.click(screen.getByRole("link", { name: /New proxy/i }));
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Warn Proxy" } });
    fireEvent.change(screen.getByLabelText("IP address and port"), { target: { value: "192.0.2.41:443" } });
    fireEvent.click(screen.getByRole("button", { name: "Create proxy" }));

    expect(await screen.findByText(/^Proxy ".*" saved with a warning$/)).toBeInTheDocument();
    expect(screen.getByText(/Proxy secret "empty-pass" has no local value/i)).toBeInTheDocument();
  });

  it("distinguishes unavailable from unreachable proxy probe states and resets probe state when switching proxies", async () => {
    const proxies = [
      { id: "px-a", name: "Proxy A", protocol: "https", address: "192.0.2.61:443", reachable_from: { core: true, edges: "all" } },
      { id: "px-b", name: "Proxy B", protocol: "https", address: "192.0.2.62:443", reachable_from: { core: true, edges: "all" } },
    ];

    mockApi([
      { method: "GET", path: "/proxies", pure: true, body: { items: proxies, next_cursor: null } },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      {
        method: "POST",
        path: "/proxies/px-a/test",
        body: {
          proxy_id: "px-a",
          senders: [
            { sender: "core", name: "Picket Core", state: "reachable", reason: null },
            { sender: "gw-1", name: "Edge One", state: "unavailable", reason: "probe unavailable on this gateway" },
            { sender: "gw-2", name: "Edge Two", state: "unreachable", reason: "connection refused" },
          ],
        },
      },
      {
        method: "POST",
        path: "/proxies/px-b/test",
        refuses: true,
        body: () => reply(503, { error: { code: "unavailable", message: "probe service busy" } }),
      },
    ]);

    renderLive("/proxies/px-a");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(inspector).findByRole("heading", { name: "Proxy A" })).toBeInTheDocument();

    fireEvent.click(within(inspector).getByRole("button", { name: /Test reachability/i }));
    const unavailableBadge = await within(inspector).findByText("Unavailable");
    const unreachableBadge = within(inspector).getByText("Unreachable");
    const reachableBadge = within(inspector).getByText("Reachable");
    expect(unavailableBadge).toHaveClass("state", "amber");
    expect(unreachableBadge).toHaveClass("state", "red");
    expect(reachableBadge).toHaveClass("state", "green");
    expect(within(inspector).getByText(/probe unavailable on this gateway/i)).toBeInTheDocument();
    expect(within(inspector).getByText(/connection refused/i)).toBeInTheDocument();

    // Switching to Proxy B resets the probe result cleanly.
    fireEvent.click(screen.getByRole("link", { name: "Proxy B" }));
    expect(await within(inspector).findByRole("heading", { name: "Proxy B" })).toBeInTheDocument();
    expect(within(inspector).queryByText(/probe unavailable on this gateway/i)).not.toBeInTheDocument();
    expect(within(inspector).queryByText(/connection refused/i)).not.toBeInTheDocument();

    // Probe error on Proxy B also resets when switching back to Proxy A.
    fireEvent.click(within(inspector).getByRole("button", { name: /Test reachability/i }));
    expect(await within(inspector).findByText("Proxy test failed")).toBeInTheDocument();
    expect(within(inspector).getByText(/probe service busy/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: "Proxy A" }));
    expect(await within(inspector).findByRole("heading", { name: "Proxy A" })).toBeInTheDocument();
    expect(within(inspector).queryByText("Proxy test failed")).not.toBeInTheDocument();
    expect(within(inspector).queryByText(/probe service busy/i)).not.toBeInTheDocument();
  });

  it("renders missing reference rows as non-links, gates Delete during pending/failed reference checks with Retry, and refetches on delete failure", async () => {
    const proxies = [
      { id: "px-ref", name: "Ref Proxy", protocol: "https", address: "192.0.2.71:443", reachable_from: { core: true, edges: [] } },
      { id: "px-race", name: "Race Proxy", protocol: "https", address: "192.0.2.72:443", reachable_from: { core: true, edges: [] } },
    ];
    const firstRefs = deferred<unknown>();
    let refCallsForRef = 0;
    let raceNowInUse = false;

    const api = mockApi([
      { method: "GET", path: "/proxies", pure: true, body: { items: proxies, next_cursor: null } },
      {
        method: "GET",
        path: "/references",
        refuses: true,
        body: async (c: Call) => {
          const id = c.query.get("id");
          if (id === "px-ref") {
            refCallsForRef += 1;
            if (refCallsForRef === 1) return await firstRefs.promise;
            return {
              used_by: [
                {
                  kind: "upstream_group",
                  id: "g-missing",
                  name: "Deleted Group",
                  field: "proxy",
                  role: "proxy",
                  exists: false,
                },
                {
                  kind: "feed_provider",
                  id: "fp-real",
                  name: "Real Feed",
                  field: "proxy",
                  role: "proxy",
                  exists: true,
                },
              ],
              uses: [
                {
                  kind: "secret",
                  id: "sec-missing",
                  name: "sec-missing",
                  field: "authentication.password_secret",
                  role: "secret",
                  exists: false,
                },
              ],
            };
          }
          if (id === "px-race") {
            return {
              used_by: raceNowInUse
                ? [
                    {
                      kind: "upstream_group",
                      id: "live-group",
                      name: "Live Group",
                      field: "proxy",
                      role: "proxy",
                      exists: true,
                    },
                  ]
                : [],
              uses: [],
            };
          }
          return { used_by: [], uses: [] };
        },
      },
      {
        method: "DELETE",
        path: "/proxies/px-race",
        refuses: true,
        body: () => {
          raceNowInUse = true;
          return reply(422, {
            error: {
              code: "in_use",
              message: 'Proxy "px-race" is still referenced by upstream group "live-group".',
            },
          });
        },
      },
    ]);

    renderLive("/proxies/px-ref");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(inspector).findByRole("heading", { name: "Ref Proxy" })).toBeInTheDocument();

    // While /references is pending, Delete stays unavailable and sends no DELETE.
    fireEvent.click(await within(inspector).findByRole("tab", { name: "Settings" }));
    const deleteBtn = within(inspector).getByRole("button", { name: /Delete proxy/i });
    expect(deleteBtn).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(deleteBtn);
    expect(api.calls.some((c) => c.method === "DELETE")).toBe(false);

    // When /references fails, Delete remains unavailable and renders a Retry button in the Delete section.
    await act(async () => {
      firstRefs.resolve(reply(500, { error: { code: "internal", message: "reference graph unavailable" } }));
      await Promise.resolve();
    });
    const deleteRetry = await within(inspector).findByRole("button", { name: "Retry" });
    expect(within(inspector).getByRole("button", { name: /Delete proxy/i })).toHaveAttribute("aria-disabled", "true");

    // Retrying resolves references: real consumer is a link, missing consumer & dependency are safe non-links.
    fireEvent.click(deleteRetry);
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    expect(await within(inspector).findByRole("link", { name: /Real Feed/i })).toHaveAttribute(
      "href",
      "/providers/fp-real",
    );
    expect(within(inspector).getByText("Deleted Group")).toBeInTheDocument();
    expect(within(inspector).queryByRole("link", { name: /Deleted Group/i })).not.toBeInTheDocument();
    expect(within(inspector).getByText("sec-missing")).toBeInTheDocument();
    expect(within(inspector).queryByRole("link", { name: /sec-missing/i })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(within(inspector).getByRole("button", { name: /Delete proxy/i })).toHaveAttribute("aria-disabled", "true");

    // Switch to Race Proxy: initial references empty -> Delete enabled; concurrent 422 in_use refetches references!
    fireEvent.click(screen.getByRole("link", { name: "Race Proxy" }));
    expect(await within(inspector).findByRole("button", { name: "Rename Race Proxy" })).toBeInTheDocument();
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    await waitFor(() => {
      expect(within(inspector).getByRole("button", { name: /Delete proxy/i })).not.toHaveAttribute(
        "aria-disabled",
        "true",
      );
    });

    fireEvent.click(within(inspector).getByRole("button", { name: /Delete proxy/i }));
    fireEvent.click(await screen.findByRole("button", { name: "Confirm delete" }));

    expect(await within(inspector).findByText("Could not delete proxy")).toBeInTheDocument();
    expect(within(inspector).getByText(/still referenced by upstream group "live-group"/i)).toBeInTheDocument();
    // References were immediately refetched, disabling Delete and showing Live Group.
    await waitFor(() => {
      expect(within(inspector).getByRole("button", { name: /Delete proxy/i })).toHaveAttribute(
        "aria-disabled",
        "true",
      );
    });
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    expect(await within(inspector).findByRole("link", { name: /Live Group/i })).toHaveAttribute(
      "href",
      "/groups/live-group",
    );
  });

  it("supports PEM import, preserves parent draft on invalid PEM or cancel, and shows Core warnings on nested trust store creation", async () => {
    const VALID_PEM_1 = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n";
    const VALID_PEM_2 = "-----BEGIN CERTIFICATE-----\nMIIBCgKCAQEA0Z3VS5JJcds3xfn/ygWy\n-----END CERTIFICATE-----\n";
    const INVALID_KEY_PEM = "-----BEGIN PRIVATE KEY-----\nnot-a-certificate\n-----END PRIVATE KEY-----\n";

    const trustStores: Record<string, unknown>[] = [
      { id: "existing-ca", name: "Existing CA", mozilla_roots: true, pem: VALID_PEM_1, certificates: [] },
    ];
    const createdUpstreams: Record<string, unknown>[] = [];

    const api = mockApi([
      listRoute("/upstreams", createdUpstreams),
      { method: "GET", path: "/upstreams/presets", body: [] },
      listRoute("/trust-stores", trustStores),
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/trust-stores",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          trustStores.push(body);
          return reply(201, {
            id: body.id,
            entity: body,
            warnings: [
              {
                severity: "warning",
                entity: "trust_store",
                id: body.id,
                field: "pem",
                code: "certificate_expiring",
                message: "certificate 1 (CN=Expiring Imported CA) expires on 2026-12-28T00:00:00Z: add its replacement before then",
              },
            ],
          });
        },
      },
      createEntityRoute("/upstreams", createdUpstreams),
    ]);

    renderLive("/upstreams");
    fireEvent.click(await screen.findByRole("button", { name: /New upstream/i }));
    const parentDialog = await screen.findByRole("dialog", { name: "New upstream" });

    // Fill parent draft and pick an existing trust store first.
    fireEvent.change(within(parentDialog).getByLabelText("Name"), { target: { value: "Branch DoT" } });
    fireEvent.change(within(parentDialog).getByLabelText("IP address"), { target: { value: "198.51.100.22" } });
    fireEvent.change(within(parentDialog).getByLabelText("DNS provider"), { target: { value: "branch" } });
    fireEvent.change(within(parentDialog).getByLabelText("TLS hostname"), { target: { value: "dot.branch.example" } });
    await chooseOption("Trust store", "Existing CA", parentDialog);
    expect(within(parentDialog).getByRole("combobox", { name: "Trust store" })).toHaveTextContent("Existing CA");

    // 1. Import an invalid PEM file (private key) -> validation error stays local; cancel preserves parent draft & selection.
    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    const invalidChild = await screen.findByRole("dialog", { name: "Create trust store" });
    fireEvent.change(within(invalidChild).getByLabelText("Name"), { target: { value: "Bad Key CA" } });
    const badFile = new File([INVALID_KEY_PEM], "private.key", { type: "application/x-pem-file" });
    fireEvent.change(within(invalidChild).getByLabelText(/Import PEM/i), { target: { files: [badFile] } });
    await waitFor(() =>
      expect(within(invalidChild).getByLabelText<HTMLTextAreaElement>("Additional CA certificates (PEM)").value).toContain(
        "BEGIN PRIVATE KEY",
      ),
    );
    fireEvent.click(within(invalidChild).getByRole("button", { name: "Create trust store" }));
    expect(await within(invalidChild).findByText("Could not create trust store")).toBeInTheDocument();
    expect(within(invalidChild).getByText(/never paste a key here/i)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/trust-stores")).toHaveLength(0);

    fireEvent.click(within(invalidChild).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(within(parentDialog).getByRole("combobox", { name: "Trust store" })).toHaveTextContent("Existing CA");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Branch DoT");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("IP address").value).toBe("198.51.100.22");

    // 2. Import valid PEM files -> Core succeeds with a certificate warning; store is selected and warning is clearly shown.
    await chooseOption("Trust store", "+ Create trust store", parentDialog);
    const warnChild = await screen.findByRole("dialog", { name: "Create trust store" });
    fireEvent.change(within(warnChild).getByLabelText("Name"), { target: { value: "Expiring Imported CA" } });
    const file1 = new File([VALID_PEM_1], "root1.pem", { type: "application/x-pem-file" });
    const file2 = new File([VALID_PEM_2], "root2.crt", { type: "application/x-pem-file" });
    fireEvent.change(within(warnChild).getByLabelText(/Import PEM/i), { target: { files: [file1] } });
    await waitFor(() =>
      expect(within(warnChild).getByLabelText<HTMLTextAreaElement>("Additional CA certificates (PEM)").value).toContain(
        VALID_PEM_1.trim(),
      ),
    );
    fireEvent.change(within(warnChild).getByLabelText(/Import PEM/i), { target: { files: [file2] } });
    await waitFor(() =>
      expect(within(warnChild).getByLabelText<HTMLTextAreaElement>("Additional CA certificates (PEM)").value).toContain(
        VALID_PEM_2.trim(),
      ),
    );
    fireEvent.click(within(warnChild).getByRole("button", { name: "Create trust store" }));

    // The dialog closes, Core's warning shows in the shell, and the parent was not written.
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(screen.getByText('Trust store "Expiring Imported CA" saved with a warning')).toBeInTheDocument();
    expect(screen.getByText(/CN=Expiring Imported CA/)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/trust-stores")).toHaveLength(1);
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/upstreams")).toHaveLength(0);

    expect(within(parentDialog).getByRole("combobox", { name: "Trust store" })).toHaveTextContent("Expiring Imported CA");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Branch DoT");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("IP address").value).toBe("198.51.100.22");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("TLS hostname").value).toBe("dot.branch.example");

    fireEvent.click(within(parentDialog).getByRole("button", { name: "Create upstream" }));
    await waitFor(() => expect(createdUpstreams).toHaveLength(1));
    expect(createdUpstreams[0]).toMatchObject({
      id: "branch-dot",
      name: "Branch DoT",
      trust_store: "expiring-imported-ca",
    });
  });

  it("preserves an unavailable saved trust store on cancel and unrelated edits in upstream Settings", async () => {
    const upstreamWithMissingStore = { ...CORP_DOT_UPSTREAM, trust_store: "missing-ca" };
    const savedUpstreams: Record<string, unknown>[] = [];

    mockApi([
      { method: "GET", path: "/upstreams", body: { items: [upstreamWithMissingStore], next_cursor: null } },
      { method: "GET", path: "/upstreams/presets", body: [] },
      {
        method: "GET",
        path: "/trust-stores",
        refuses: true,
        body: () => reply(500, { error: { code: "internal", message: "trust store list unavailable" } }),
      },
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/upstreams/u-dot/health",
        body: { upstream_id: "u-dot", sender: "core", sender_name: "Core", online: true, paths: [] },
      },
      resolvedUpstreamRoute(upstreamWithMissingStore),
      updateEntityRoute("/upstreams/u-dot", "u-dot", savedUpstreams),
    ]);

    renderLive("/upstreams/u-dot/settings");
    const nameInput = await screen.findByLabelText("Name");
    expect(screen.getByRole("combobox", { name: "Trust store" })).toHaveTextContent("missing-ca");

    // Open nested creation and cancel: unavailable saved reference remains intact.
    await chooseOption("Trust store", "+ Create trust store");
    const childDialog = await screen.findByRole("dialog", { name: "Create trust store" });
    fireEvent.click(within(childDialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create trust store" })).not.toBeInTheDocument());
    expect(screen.getByRole("combobox", { name: "Trust store" })).toHaveTextContent("missing-ca");

    // Unrelated edit preserves trust_store in PUT /upstreams/u-dot.
    fireEvent.change(nameInput, { target: { value: "Corp DoT Renamed" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(savedUpstreams).toHaveLength(1));
    expect(savedUpstreams[0]).toMatchObject({
      id: "u-dot",
      name: "Corp DoT Renamed",
      trust_store: "missing-ca",
    });
  });
});

describe("standalone proxy editor lifecycle (#1421)", () => {
  it("ignores delayed standalone New proxy and Settings edit replies after leaving or replacing the editor while keeping created proxies discoverable and ordinary create intact (#1421)", async () => {
    let otherProxy: Record<string, unknown> = {
      id: "px-other",
      name: "Other Proxy",
      protocol: "https",
      address: "192.0.2.90:443",
      reachable_from: { core: true, edges: "all" },
    };
    const thirdProxy: Record<string, unknown> = {
      id: "px-third",
      name: "Third Proxy",
      protocol: "https",
      address: "192.0.2.95:443",
      reachable_from: { core: true, edges: "all" },
    };
    const proxies: Record<string, unknown>[] = [otherProxy, thirdProxy];
    const delayedOverview = deferred<unknown>();
    const delayedSwitch = deferred<unknown>();
    const delayedFailure = deferred<unknown>();
    const delayedEditOk = deferred<unknown>();
    const delayedEditFail = deferred<unknown>();
    let editAttempts = 0;

    const api = mockApi([
      { method: "GET", path: "/proxies", pure: true, body: () => ({ items: proxies, next_cursor: null }) },
      {
        method: "GET",
        path: /^\/proxies\/[^/]+$/,
        pure: true,
        body: (c: Call) => {
          const id = c.path.slice("/proxies/".length);
          return proxies.find((p) => p.id === id) ?? reply(404, { error: { code: "not_found", message: "missing" } });
        },
      },
      { method: "GET", path: "/secrets", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
      {
        method: "PUT",
        path: "/proxies/px-other",
        refuses: true,
        body: async (c: Call) => {
          editAttempts += 1;
          const body = c.body as Record<string, unknown>;
          if (editAttempts === 1) {
            await delayedEditOk.promise;
            otherProxy = body;
            proxies[0] = body;
            return { id: "px-other", entity: body, warnings: [] };
          }
          return await delayedEditFail.promise;
        },
      },
      {
        method: "POST",
        path: "/proxies",
        refuses: true,
        body: async (c: Call) => {
          const body = c.body as Record<string, unknown>;
          if (body.id === "standalone-late-proxy") {
            await delayedOverview.promise;
            proxies.push(body);
            return reply(201, {
              id: body.id,
              entity: body,
              warnings: [
                {
                  severity: "warning",
                  entity: "proxy",
                  id: body.id,
                  field: "address",
                  code: "unreachable",
                  message: "late warning should not navigate",
                },
              ],
            });
          }
          if (body.id === "switch-late-proxy") {
            await delayedSwitch.promise;
            proxies.push(body);
            return reply(201, { id: body.id, entity: body, warnings: [] });
          }
          if (body.id === "fail-late-proxy") {
            return await delayedFailure.promise;
          }
          proxies.push(body);
          return reply(201, { id: body.id, entity: body, warnings: [] });
        },
      },
    ]);

    renderLive("/proxies");
    fireEvent.click(await screen.findByRole("link", { name: /New proxy/i }));
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Standalone Late Proxy" } });
    fireEvent.change(screen.getByLabelText("IP address and port"), { target: { value: "192.0.2.88:8443" } });
    fireEvent.click(screen.getByRole("button", { name: "Create proxy" }));
    await waitFor(() => expect(api.calls.filter((c) => c.method === "POST" && c.path === "/proxies")).toHaveLength(1));

    // 1. Navigate to Overview before delayed 201 resolves -> must stay on Overview without stale toast.
    fireEvent.click(screen.getByRole("link", { name: "Overview" }));
    await screen.findByRole("heading", { name: "Overview" });
    expect(window.location.pathname).toBe("/overview");

    await act(async () => {
      delayedOverview.resolve(undefined);
      await Promise.resolve();
    });
    await waitFor(() => expect(proxies.some((p) => p.id === "standalone-late-proxy")).toBe(true));
    await act(async () => {
      await Promise.resolve();
    });
    expect(window.location.pathname).toBe("/overview");
    expect(screen.getByRole("heading", { name: "Overview" })).toBeInTheDocument();
    expect(screen.queryByText(/Proxy created/i)).not.toBeInTheDocument();

    // Navigating back to Proxies discovers the server-created proxy on list read.
    fireEvent.click(screen.getByRole("button", { name: "Manage" }));
    fireEvent.click(await screen.findByRole("link", { name: "Proxies" }));
    expect(await screen.findByRole("link", { name: "Standalone Late Proxy" })).toBeInTheDocument();

    // 2. Leave New proxy for another proxy record before delayed 201 arrives -> stays on Other Proxy.
    fireEvent.click(screen.getByRole("link", { name: /New proxy/i }));
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Switch Late Proxy" } });
    fireEvent.change(screen.getByLabelText("IP address and port"), { target: { value: "192.0.2.89:8443" } });
    fireEvent.click(screen.getByRole("button", { name: "Create proxy" }));
    await waitFor(() => expect(api.calls.filter((c) => c.method === "POST" && c.path === "/proxies")).toHaveLength(2));

    fireEvent.click(screen.getByRole("link", { name: "Other Proxy" }));
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    expect(await within(inspector).findByRole("heading", { name: "Other Proxy" })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/proxies/px-other");

    await settleDeferred(api, "/proxies", () => delayedSwitch.resolve(undefined), () => {
      expect(proxies.some((p) => p.id === "switch-late-proxy")).toBe(true);
    });
    expect(window.location.pathname).toBe("/proxies/px-other");
    expect(within(inspector).getByRole("heading", { name: "Other Proxy" })).toBeInTheDocument();
    expect(screen.queryByText(/Proxy created/i)).not.toBeInTheDocument();

    // 3. Existing Settings edit: delayed success and delayed failure after switching to Third Proxy ignore stale toast and error.
    fireEvent.click(within(inspector).getByRole("tab", { name: "Settings" }));
    fireEvent.change(await within(inspector).findByLabelText("Name"), { target: { value: "Other Proxy Renamed" } });
    fireEvent.click(within(inspector).getByRole("button", { name: "Apply Changes" }));
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "PUT" && c.path === "/proxies/px-other")).toHaveLength(1),
    );

    fireEvent.click(screen.getByRole("link", { name: "Third Proxy" }));
    expect(await within(inspector).findByRole("heading", { name: "Third Proxy" })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/proxies/px-third");

    await settleDeferred(api, "/proxies", () => delayedEditOk.resolve(undefined), () => {
      expect(otherProxy.name).toBe("Other Proxy Renamed");
    });
    expect(window.location.pathname).toBe("/proxies/px-third");
    expect(screen.queryByText(/Proxy saved/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: "Other Proxy Renamed" }));
    fireEvent.click(await within(inspector).findByRole("tab", { name: "Settings" }));
    fireEvent.change(await within(inspector).findByLabelText("Name"), { target: { value: "Other Proxy Bad Edit" } });
    fireEvent.click(within(inspector).getByRole("button", { name: "Apply Changes" }));
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "PUT" && c.path === "/proxies/px-other")).toHaveLength(2),
    );

    fireEvent.click(screen.getByRole("link", { name: "Third Proxy" }));
    expect(await within(inspector).findByRole("heading", { name: "Third Proxy" })).toBeInTheDocument();
    await settleDeferred(api, "/proxies", () =>
      delayedEditFail.resolve(reply(422, { error: { code: "invalid", message: "abandoned edit error" } })),
    );
    expect(window.location.pathname).toBe("/proxies/px-third");
    expect(screen.queryByText(/abandoned edit error/i)).not.toBeInTheDocument();

    // 4. Delayed failure after replacing New proxy with a fresh New proxy must not leak errors into the new editor.
    fireEvent.click(screen.getByRole("link", { name: /New proxy/i }));
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Fail Late Proxy" } });
    fireEvent.change(screen.getByLabelText("IP address and port"), { target: { value: "192.0.2.91:8443" } });
    fireEvent.click(screen.getByRole("button", { name: "Create proxy" }));
    await waitFor(() => expect(api.calls.filter((c) => c.method === "POST" && c.path === "/proxies")).toHaveLength(3));

    fireEvent.click(screen.getByRole("button", { name: "Close details" }));
    await waitFor(() => expect(screen.queryByRole("complementary", { name: "Details" })).not.toBeInTheDocument());
    fireEvent.click(screen.getByRole("link", { name: /New proxy/i }));
    const freshName = await screen.findByLabelText<HTMLInputElement>("Name");
    fireEvent.change(freshName, { target: { value: "Ordinary Proxy" } });
    fireEvent.change(screen.getByLabelText("IP address and port"), { target: { value: "192.0.2.92:8443" } });

    await settleDeferred(api, "/proxies", () =>
      delayedFailure.resolve(reply(422, { error: { code: "invalid", message: "abandoned proxy error" } })),
    );
    expect(screen.queryByText(/abandoned proxy error/i)).not.toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("Ordinary Proxy");

    // 5. Ordinary create still selects the newly created proxy and shows creation notice.
    fireEvent.click(screen.getByRole("button", { name: "Create proxy" }));
    await waitFor(() => expect(window.location.pathname).toBe("/proxies/ordinary-proxy"));
    expect(await screen.findByText("Proxy created")).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Ordinary Proxy" })).toBeInTheDocument();
  });
});
