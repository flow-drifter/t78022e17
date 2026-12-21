// "Used by" keeps the last known references when a refetch fails, and says so with a Retry (#1585).
// The UniFi gateway page has no Delete section, so this Retry is its only way to read them again.
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { qk } from "@/api/queries";
import { mockApi, reply } from "@/test/mock-api";
import { makeClientRoutes, renderLive } from "./clients-test-fixtures";

const USER = { kind: "profile", id: "home", name: "Home profile", field: "edges", role: "reference", exists: true };
const RECOVERED = { kind: "upstream", id: "secure-dns", name: "Secure DNS", field: "edges", role: "reference", exists: true };
const EMPTY = "Not referenced by any saved resource.";

function usedBy(): HTMLElement {
  const section = screen.getByRole("heading", { level: 3, name: "Used by" }).closest("section");
  if (!(section instanceof HTMLElement)) throw new Error("Expected the Used by section");
  return section;
}

describe("Used by after a failed references refetch (#1585)", () => {
  for (const cached of ["empty", "listed"] as const) {
    it(`keeps the ${cached} list on a gateway, warns with Retry, and recovers`, async () => {
      let refs: "empty" | "listed" | "fail" | "recovered" = cached;
      let failures = 0;
      const api = mockApi(
        makeClientRoutes({
          edges: [{ id: "e1", name: "Office gateway", gateway_id: "gw-1", online: true }],
          extra: [
            { method: "GET", path: "/edges/e1/status", body: { edge: "e1", online: true, conditions: [] } },
            {
              method: "GET",
              path: "/references",
              refuses: true,
              body: () => {
                if (refs === "fail") {
                  failures += 1;
                  return reply(503, { error: { code: "unavailable", message: `references unavailable (${failures})` } });
                }
                const usedBy = { empty: [], listed: [USER], recovered: [RECOVERED] }[refs];
                return { kind: "edge", id: "e1", complete: true, used_by: usedBy, uses: [] };
              },
            },
          ],
        }),
      );
      const refReads = () => api.calls.filter((c) => c.method === "GET" && c.path === "/references").length;
      const { qc } = renderLive("/unifi/e1");

      await screen.findByRole("heading", { level: 3, name: "Used by" });
      await waitFor(() => expect(within(usedBy()).getByText(cached === "empty" ? EMPTY : USER.name)).toBeInTheDocument());
      expect(within(usedBy()).queryByText("Showing last loaded references")).toBeNull();

      // A background refetch fails: the last list stays, with a warning and Retry beside it.
      refs = "fail";
      const readsBefore = refReads();
      await act(async () => {
        await qc.invalidateQueries({ queryKey: qk.references("edge", "e1") });
      });
      expect(refReads()).toBeGreaterThan(readsBefore);
      const section = usedBy();
      expect(await within(section).findByText("Showing last loaded references")).toBeInTheDocument();
      expect(within(section).getByText(/references unavailable \(1\)/)).toBeInTheDocument();
      expect(within(section).getByText(cached === "empty" ? EMPTY : USER.name)).toBeInTheDocument();

      // Retry while the read still fails keeps the warning and the list, with the new failure.
      fireEvent.click(within(section).getByRole("button", { name: "Retry" }));
      expect(await within(usedBy()).findByText(/references unavailable \(2\)/)).toBeInTheDocument();
      expect(within(usedBy()).getByText("Showing last loaded references")).toBeInTheDocument();
      expect(within(usedBy()).getByText(cached === "empty" ? EMPTY : USER.name)).toBeInTheDocument();
      await waitFor(() => expect(within(usedBy()).getByRole("button", { name: "Retry" })).toBeEnabled());

      // Retry once the read works again: the warning goes and the fresh list shows.
      refs = "recovered";
      fireEvent.click(within(usedBy()).getByRole("button", { name: "Retry" }));
      await waitFor(() => expect(within(usedBy()).queryByText("Showing last loaded references")).toBeNull());
      expect(within(usedBy()).getByText(RECOVERED.name)).toBeInTheDocument();
      expect(within(usedBy()).queryByText(USER.name)).toBeNull();
      expect(within(usedBy()).queryByText(EMPTY)).toBeNull();
    });
  }
});
