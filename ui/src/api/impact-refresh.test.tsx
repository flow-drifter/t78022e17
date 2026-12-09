// A shown impact preview reads again after another config or settings write from this tab (#301).
import * as React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { invalidateConfig, useConfigImpact, useSaveSettings } from "@/api/queries";

const json = (body: unknown) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });

/** Core: counts previews; answers a settings save with a view. */
function core() {
  const previews = { n: 0 };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      if (new URL(req.url, "http://x").pathname.endsWith("/config/impact")) {
        previews.n++;
        return json({ devices_changed: { items: [] } });
      }
      return json({ version: "v2", settings: {} });
    }),
  );
  return previews;
}

function render() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
  const hook = renderHook(
    () => ({ impact: useConfigImpact({ kind: "settings", op: "put", body: { default_profile: "p1" } }), save: useSaveSettings() }),
    { wrapper },
  );
  return { qc, hook };
}

afterEach(() => vi.unstubAllGlobals());

describe("a shown impact preview", () => {
  it("reads again after a write to one kind (the clients' order)", async () => {
    const previews = core();
    const { qc, hook } = render();
    await waitFor(() => expect(hook.result.current.impact.isSuccess).toBe(true));
    expect(previews.n).toBe(1);
    act(() => invalidateConfig(qc, "clients"));
    await waitFor(() => expect(previews.n).toBe(2));
    hook.unmount();
  });

  it("reads again after a settings save", async () => {
    const previews = core();
    const { hook } = render();
    await waitFor(() => expect(hook.result.current.impact.isSuccess).toBe(true));
    expect(previews.n).toBe(1);
    await act(() => hook.result.current.save.mutateAsync({ patch: { alerts: null } }));
    await waitFor(() => expect(previews.n).toBe(2));
    hook.unmount();
  });
});
