import { renderHook, waitFor } from "@testing-library/react";
import { QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi } from "@/test/mock-api";
import { refreshConfig } from "./entities";
import { qk } from "./keys";
import { useDownloadModules } from "./lists";
import { useLookupModules } from "./lookups";

// Nothing tells a console that somebody uploaded a plugin in another one.
it.each([
  ["/download-modules", qk.downloadModules, useDownloadModules],
  ["/lookup-modules", qk.lookupModules, useLookupModules],
] as const)("reads %s again when a page that needs them opens later", async (path, key, useModules) => {
  mockApi([{ path, body: [{ id: "example_list", plugin: true }] }]);
  const qc = makeQueryClient({ retry: false });
  qc.setQueryData(key, [], { updatedAt: 1 });
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
  const { result } = renderHook(() => useModules().data?.map((m) => m.id), { wrapper });
  await waitFor(() => expect(result.current).toEqual(["example_list"]));
});

// Each plugin names the providers that use it.
it.each(["feed-providers", "lookup-providers"] as const)("reads the plugins again after a change of %s", async (kind) => {
  mockApi();
  const qc = makeQueryClient({ retry: false });
  qc.setQueryData(qk.plugins, { items: [], max_size: 1 });
  await refreshConfig(qc, kind);
  expect(qc.getQueryState(qk.plugins)?.isInvalidated).toBe(true);
});
