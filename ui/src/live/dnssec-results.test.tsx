import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { DnssecAuditRow } from "./dnssec-results";

const result = (id: number, name: string, outcome: string) => ({
  id,
  name,
  qtype: "A",
  outcome,
  kind: "answer",
  zone: null,
  ede: null,
  ede_text: null,
  proof: null,
  group: "g-cf",
  edges: [],
  clients: [],
  groups: [],
  answer_id: null,
  received_at: null,
  at: "2026-11-24T01:00:00Z",
});

function renderRow() {
  render(
    <QueryClientProvider client={makeQueryClient({ retry: false })}>
      <DnssecAuditRow />
    </QueryClientProvider>,
  );
  const row = screen.getByText("DNSSEC audit").closest("details")!;
  return { row, summary: row.querySelector("summary")! };
}

describe("DNSSEC audit on System status", () => {
  it("names the newest result and filters the list without changing that summary", async () => {
    const items = [result(2, "signed.example", "secure"), result(1, "forged.example", "bogus")];
    mockApi([
      {
        method: "GET",
        path: "/dnssec/results",
        body: (c: Call) => {
          const outcome = c.query.get("outcome");
          return { items: items.filter((r) => !outcome || r.outcome === outcome), next_cursor: null, range: null };
        },
      },
    ]);
    const { row, summary } = renderRow();
    await waitFor(() => expect(summary).toHaveTextContent(/Last result/));
    const table = within(row).getByRole("table", { name: "Recent DNSSEC results", hidden: true });
    expect(within(table).getByText("secure")).toHaveClass("green");
    expect(within(table).getByText("bogus")).toHaveClass("red");

    row.setAttribute("open", "");
    fireEvent.click(within(row).getByRole("combobox", { name: "Filter DNSSEC outcomes" }));
    const insecure = await screen.findByRole("option", { name: "Insecure" });
    fireEvent.pointerDown(insecure);
    fireEvent.click(insecure);
    expect(await within(row).findByText(/^No DNSSEC results/)).toBeInTheDocument();
    expect(summary).toHaveTextContent(/Last result/);
  });

  it("says when the results can't be read", async () => {
    mockApi([
      { method: "GET", path: "/dnssec/results", body: reply(500, { error: { code: "internal", message: "store unavailable" } }) },
    ]);
    const { row, summary } = renderRow();
    await waitFor(() => expect(summary).toHaveTextContent("Unavailable"));
    expect(within(row).getByText("Could not load DNSSEC results")).toBeInTheDocument();
  });
});
