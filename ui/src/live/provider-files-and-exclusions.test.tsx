import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { BundleDef, FeedDef, FeedProviderDef, ProviderFile } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";

async function choose(label: string, optionLabel: string) {
  fireEvent.click(await screen.findByRole("combobox", { name: label }));
  const opt = await screen.findByRole("option", { name: optionLabel });
  fireEvent.pointerDown(opt);
  fireEvent.mouseUp(opt);
  fireEvent.click(opt);
}

function makeFile(overrides: Partial<ProviderFile> & { file: string }): ProviderFile {
  return {
    selected: false,
    excluded: false,
    excluded_by: [],
    feed: null,
    no_feed: null,
    detected_format: null,
    detect_outcome: null,
    detect_candidates: [],
    confirmed_format: null,
    ...overrides,
  };
}

describe("Provider Files formats, templates, probe limit, and exclusions (#1279, #1280)", () => {
  it("sends existing feed saved format on bundle attachment without requiring probe and surfaces the 50-file probe batch limit (#1279)", async () => {
    const provider: FeedProviderDef = {
      id: "gh",
      name: "GitHub Lists",
      module: "github",
      enabled: true,
      config: { owner: "o", repo: "r" },
      files: [{ match: "lists/custom.txt", feed: { format: "adblock", category: "security" } }],
      exclude: [],
    };
    const feeds: FeedDef[] = [
      {
        id: "gh-custom",
        name: "Custom Malware",
        provider: "gh",
        file: "lists/custom.txt",
        format: "adblock",
        category: "security",
        enabled: true,
      },
    ];
    const bundles: BundleDef[] = [
      { id: "block-main", name: "Main block", purpose: "block", feeds: [] },
    ];
    const probedSet = new Set<string>();
    const manyFiles: ProviderFile[] = [
      makeFile({ file: "lists/custom.txt", selected: true, feed: "gh-custom" }),
      makeFile({
        file: "lists/new.txt",
        detect_outcome: "detected",
        detected_format: "hosts",
      }),
      ...Array.from({ length: 63 }, (_, i) =>
        makeFile({ file: `lists/batch-${String(i + 1).padStart(2, "0")}.txt` }),
      ),
    ];

    const api = mockApi([
      { path: "/download-modules", body: [{ id: "github", lists_files: true, formats: ["adblock", "hosts", "plain"] }] },
      { path: "/feed-providers", body: { items: [provider] } },
      { path: "/feed-provider-status", body: { items: [] } },
      {
        path: "/feed-providers/gh/status",
        body: {
          provider: "gh",
          name: "GitHub Lists",
          module: "github",
          enabled: true,
          checking: false,
          checks_24h: 1,
          failures_24h: 0,
          feeds: ["gh-custom"],
          lists_files: true,
          listing_incomplete: false,
          pending_review: 0,
          skipped: { provider_cap: 0, install_limit: 0, pending: 0, cap: 50, limit: 100 },
          trigger: "dynamic",
        },
      },
      {
        path: "/feed-providers/gh/listing",
        body: () => ({
          items: manyFiles.map((f) =>
            probedSet.has(f.file)
              ? { ...f, detect_outcome: "detected", detected_format: "adblock" }
              : f,
          ),
          prefixes: [],
          next_cursor: null,
          listing: { files: manyFiles.length, whole: true },
        }),
      },
      {
        method: "POST",
        path: "/feed-providers/gh/files/probe",
        body: (c: Call) => {
          const req = c.body as { files: string[] };
          for (const f of req.files) probedSet.add(f);
          return req.files.map((file) => ({
            file,
            outcome: "detected",
            detected_format: "adblock",
            candidates: ["adblock"],
            error: null,
          }));
        },
      },
      {
        method: "POST",
        path: "/feed-providers/gh/files/apply",
        body: { added: ["gh-new"], removed: [], ignored: [], unignored: [], bundles_updated: ["block-main"], outcome: { revision: 2, warnings: [], effects: [] } },
      },
      { path: "/feeds", body: { items: feeds } },
      { path: "/bundles", body: { items: bundles } },
    ]);

    window.history.replaceState(null, "", "/providers/gh/files");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);

    // 1. Existing unprobed feed + new probed file: omits format on the existing feed so Core
    //    always preserves its saved format and template without demanding a manual format picker.
    const customBox = await screen.findByRole("checkbox", { name: "Select lists/custom.txt" });
    fireEvent.click(customBox);
    fireEvent.click(screen.getByRole("checkbox", { name: "Select lists/new.txt" }));
    fireEvent.click(screen.getByRole("button", { name: /2 selected/ }));
    expect(screen.queryByRole("combobox", { name: "Format for lists/custom.txt" })).toBeNull();
    await choose("Target bundle", "Main block");
    fireEvent.click(screen.getByRole("button", { name: "Apply selection" }));

    await waitFor(() => {
      const apply = api.calls.find((c) => c.method === "POST" && c.path === "/feed-providers/gh/files/apply");
      expect(apply?.body).toEqual({
        add: [
          { file: "lists/custom.txt", bundles: ["block-main"] },
          { file: "lists/new.txt", format: "hosts", bundles: ["block-main"] },
        ],
      });
    });

    // 2. Visible 50-file probe batch limit: 64 unprobed files (custom + 63 batch files) -> button and notice show 50 of 64, second click probes remaining 14.
    const probeBtn = await screen.findByRole("button", { name: /Probe formats \(50 of 64\)/ });
    fireEvent.click(probeBtn);
    expect(
      await screen.findByText(/Probed 50 of 64 files \(maximum 50 per request\)\. 14 remaining/),
    ).toBeVisible();

    fireEvent.click(screen.getByRole("button", { name: "Probe formats" }));
    await waitFor(() => {
      const probeCalls = api.calls.filter((c) => c.method === "POST" && c.path === "/feed-providers/gh/files/probe");
      expect(probeCalls).toHaveLength(2);
      expect((probeCalls[0]?.body as { files: string[] }).files).toHaveLength(50);
      expect((probeCalls[1]?.body as { files: string[] }).files).toHaveLength(14);
    });
  });

  it("distinguishes excluded files, removes effective exclusions, blocks ignoring active feeds, requires confirmation to remove feeds, and guards templated/multiple globs (#1280)", async () => {
    let provider: FeedProviderDef = {
      id: "ex",
      name: "Exclusions Provider",
      module: "github",
      enabled: true,
      config: { owner: "o", repo: "r" },
      files: [{ match: "lists/*.txt", feed: { format: "adblock", category: "security" } }],
      exclude: ["lists/ignored.txt", "lists/*.bak"],
    };
    const feeds: FeedDef[] = [
      {
        id: "ex-active",
        name: "Active List",
        provider: "ex",
        file: "lists/active.txt",
        format: "adblock",
        enabled: true,
      },
    ];
    const bundles: BundleDef[] = [
      { id: "block-main", name: "Main block", purpose: "block", feeds: [{ feed: "ex-active" }] },
    ];

    const api = mockApi([
      { path: "/download-modules", body: [{ id: "github", lists_files: true, formats: ["adblock", "plain"] }] },
      { path: "/feed-providers", body: () => ({ items: [provider] }) },
      { path: "/feed-provider-status", body: { items: [] } },
      {
        path: "/feed-providers/ex/status",
        body: {
          provider: "ex",
          name: "Exclusions Provider",
          module: "github",
          enabled: true,
          checking: false,
          checks_24h: 1,
          failures_24h: 0,
          feeds: ["ex-active"],
          lists_files: true,
          listing_incomplete: false,
          pending_review: 0,
          skipped: { provider_cap: 0, install_limit: 0, pending: 0, cap: 50, limit: 100 },
          trigger: "dynamic",
        },
      },
      {
        path: "/feed-providers/ex/listing",
        body: () => ({
          items: [
            makeFile({ file: "lists/active.txt", selected: true, feed: "ex-active" }),
            makeFile({
              file: "lists/ignored.txt",
              excluded: (provider.exclude ?? []).includes("lists/ignored.txt"),
              excluded_by: (provider.exclude ?? []).includes("lists/ignored.txt") ? ["lists/ignored.txt"] : [],
            }),
            makeFile({
              file: "lists/old.bak",
              excluded: (provider.exclude ?? []).includes("lists/*.bak"),
              excluded_by: (provider.exclude ?? []).includes("lists/*.bak") ? ["lists/*.bak"] : [],
            }),
            makeFile({ file: "lists/open.txt" }),
          ],
          prefixes: [],
          next_cursor: null,
          listing: { files: 4, whole: true },
        }),
      },
      {
        method: "POST",
        path: "/feed-providers/ex/files/apply",
        body: (c: Call) => {
          const req = c.body as { unignore?: string[]; inclusion_pattern?: string };
          if (req.unignore) {
            provider = {
              ...provider,
              exclude: (provider.exclude ?? []).filter((x) => !req.unignore?.includes(x)),
            };
          }
          if (req.inclusion_pattern !== undefined) {
            const pat = req.inclusion_pattern.trim();
            provider = {
              ...provider,
              files: pat ? [{ match: pat, feed: { format: "adblock", category: "security" } }] : [],
            };
          }
          return { added: [], removed: [], ignored: [], unignored: req.unignore ?? [], bundles_updated: [], outcome: { revision: 2, warnings: [], effects: [] } };
        },
      },
      { path: "/feeds", body: { items: feeds } },
      { path: "/bundles", body: { items: bundles } },
    ]);

    window.history.replaceState(null, "", "/providers/ex/files");
    const first = render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);

    // 1. Excluded paths show "Excluded" + matching pattern, never "Available".
    const table = await screen.findByRole("table", { name: "Provider files" });
    const ignoredRow = within(table).getByText("lists/ignored.txt").closest("tr")!;
    expect(within(ignoredRow).getByText("Excluded")).toBeVisible();
    expect(within(ignoredRow).getByText(/Excluded by lists\/ignored\.txt/)).toBeVisible();
    expect(within(ignoredRow).queryByText("Available")).toBeNull();

    const globRow = within(table).getByText("lists/old.bak").closest("tr")!;
    expect(within(globRow).getByText("Excluded")).toBeVisible();
    expect(within(globRow).getByText(/Excluded by lists\/\*\.bak/)).toBeVisible();

    // 2. Effective exclusions section exposes patterns and removes glob exclusion.
    fireEvent.click(screen.getByRole("button", { name: "Remove exclusion lists/*.bak" }));
    await waitFor(() => {
      const call = api.calls.find(
        (c) =>
          c.method === "POST" &&
          c.path === "/feed-providers/ex/files/apply" &&
          JSON.stringify(c.body) === JSON.stringify({ unignore: ["lists/*.bak"] }),
      );
      expect(call).toBeDefined();
    });

    // 3a. Choosing Ignore on an available file and then adding an active feed keeps Ignore
    //     selected with a warning and disables Apply instead of silently switching to Add.
    fireEvent.click(screen.getByRole("checkbox", { name: "Select lists/open.txt" }));
    fireEvent.click(screen.getByRole("button", { name: /1 selected/ }));
    await choose("File action", "Ignore files");
    fireEvent.click(screen.getByRole("checkbox", { name: "Select lists/active.txt" }));
    expect(screen.getByRole("combobox", { name: "File action" })).toHaveTextContent("Ignore files");
    expect(screen.getByText(/Active feeds cannot be ignored/)).toBeVisible();
    expect(screen.getByRole("button", { name: "Apply selection" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Clear selection" }));

    // 3b. Active feed selection does not offer Ignore and requires explicit confirmation to remove.
    fireEvent.click(screen.getByRole("checkbox", { name: "Select lists/active.txt" }));
    fireEvent.click(screen.getByRole("button", { name: /1 selected/ }));
    fireEvent.click(screen.getByRole("combobox", { name: "File action" }));
    expect(screen.queryByRole("option", { name: "Ignore files" })).toBeNull();
    const removeOpt = await screen.findByRole("option", { name: "Remove existing feeds" });
    fireEvent.pointerDown(removeOpt);
    fireEvent.mouseUp(removeOpt);
    fireEvent.click(removeOpt);

    const removeBtn = screen.getByRole("button", { name: "Remove 1 feed" });
    expect(removeBtn).toBeDisabled();
    expect(screen.getByText(/Affected bundles: Main block/)).toBeVisible();
    fireEvent.click(screen.getByRole("checkbox", { name: "Confirm removing 1 active feed" }));
    expect(removeBtn).toBeEnabled();
    fireEvent.click(removeBtn);

    await waitFor(() => {
      const call = api.calls.find(
        (c) =>
          c.method === "POST" &&
          c.path === "/feed-providers/ex/files/apply" &&
          JSON.stringify(c.body) === JSON.stringify({ remove: ["ex-active"] }),
      );
      expect(call).toBeDefined();
    });

    // 4. Single templated glob displays template preservation notice and warns when clearing.
    expect(screen.getByText(/Saved template preserved on rename: format: Adblock, category: security/)).toBeVisible();
    const patInput = screen.getByLabelText("Inclusion pattern");
    fireEvent.change(patInput, { target: { value: "" } });
    expect(screen.getByText(/Clearing removes saved template/)).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const clearCall = api.calls.find(
        (c) =>
          c.method === "POST" &&
          c.path === "/feed-providers/ex/files/apply" &&
          JSON.stringify(c.body) === JSON.stringify({ inclusion_pattern: "" }),
      );
      expect(clearCall).toBeDefined();
    });
    first.unmount();

    // 5. Multiple templated inclusion patterns disable single-pattern editing to prevent destructive overwrites.
    provider = {
      ...provider,
      files: [
        { match: "lists/*.txt", feed: { format: "plain", category: "security" } },
        { match: "rules/*.rules", feed: { format: "suricata" } },
      ],
    };
    window.history.replaceState(null, "", "/providers/ex/files");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    expect(await screen.findByText("Multiple inclusion patterns configured")).toBeVisible();
    expect(screen.queryByLabelText("Inclusion pattern")).toBeNull();
    expect(screen.getByText(/lists\/\*\.txt/)).toBeVisible();
    expect(screen.getByText(/rules\/\*\.rules/)).toBeVisible();
  });
});
