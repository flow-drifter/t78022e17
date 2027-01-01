import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { BundleDef, FeedDef, FeedProviderDef, ProviderFile } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import {
  chooseComboboxOption as choose,
  makeProviderFile as makeFile,
  makeProviderStatus,
} from "./provider-test-helpers";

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
        body: makeProviderStatus({ provider: "gh", name: "GitHub Lists", feeds: ["gh-custom"] }),
      },
      {
        path: "/feed-providers/gh/listing",
        body: () => ({
          items: manyFiles.map((f) =>
            probedSet.has(f.file)
              ? { ...f, detect_outcome: "detected", detected_format: "adblock" }
              : f,
          ),
          total: manyFiles.length,
          prefixes: [],
          next_cursor: null,
          listing: { files: manyFiles.length, whole: true },
          source_version: "1",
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
            addresses_only: false,
            previews: [],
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

    window.history.replaceState(null, "", "/feed-providers/gh/files");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);

    // 1. Existing unprobed feed + new probed file: omits format on the existing feed so Core
    //    always preserves its saved format and template without demanding a manual format picker.
    const customBox = await screen.findByRole("checkbox", { name: "Select lists/custom.txt" });
    fireEvent.click(customBox);
    fireEvent.click(screen.getByRole("checkbox", { name: "Select lists/new.txt" }));
    fireEvent.click(screen.getByRole("button", { name: "Add as feeds" }));
    expect(screen.queryByRole("combobox", { name: "Format for lists/custom.txt" })).toBeNull();
    await choose("Target bundle", "Main block");
    fireEvent.click(screen.getByRole("button", { name: "Add 2 feeds" }));

    await waitFor(() => {
      const apply = api.calls.find((c) => c.method === "POST" && c.path === "/feed-providers/gh/files/apply");
      expect(apply?.body).toEqual({
        source_version: "1",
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

  it("drops the preview of a selected file that is off the page once the files entries change", async () => {
    const provider: FeedProviderDef = {
      id: "gh", name: "GitHub Lists", module: "github", enabled: true,
      config: { owner: "o", repo: "r" },
      files: [{ match: "*.txt", feed: { format_options: { all_as_dns: false } } }], exclude: [],
    };
    const file = makeFile({
      file: "rules.txt",
      detect_outcome: "detected",
      detected_format: "adblock",
      previews: [{
        format: "adblock",
        format_options: { domains_as: "exact", all_as_dns: false },
        parse: { all_rules: { names: 4, important: 0, samples: ["heroagigo.com"], important_samples: [] } },
      }],
    });
    let listed = [file];
    let saved = provider;
    mockApi([
      { path: "/download-modules", body: [{ id: "github", lists_files: true, formats: ["adblock"] }] },
      { path: "/feed-providers", body: () => ({ items: [saved] }) },
      { path: "/feed-provider-status", body: { items: [] } },
      { path: "/feed-providers/gh/status", body: makeProviderStatus({ provider: "gh", name: "GitHub Lists", feeds: [] }) },
      {
        path: "/feed-providers/gh/listing",
        body: () => ({ items: listed, total: listed.length, prefixes: [], next_cursor: null, listing: { files: 2, whole: false }, source_version: "1" }),
      },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
    ]);
    window.history.replaceState(null, "", "/feed-providers/gh/files");
    const queryClient = makeQueryClient({ retry: false });
    render(<LiveApp queryClient={queryClient} />);
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select rules.txt" }));
    fireEvent.click(screen.getByRole("button", { name: "Add as feed" }));

    listed = [makeFile({ file: "other.txt" })];
    await act(() => queryClient.invalidateQueries());
    expect(await screen.findByRole("checkbox", { name: "Select other.txt", hidden: true })).toBeVisible();
    expect(screen.getByRole("region", { name: "Preview of rules.txt" })).toBeVisible();

    saved = { ...provider, files: [{ match: "*.rules" }] };
    await act(() => queryClient.invalidateQueries());
    await waitFor(() => expect(screen.queryByRole("region", { name: "Preview of rules.txt" })).toBeNull());
    expect(screen.getByText("1 selected")).toBeVisible();
  });

  it("previews what new feeds read and sends only the format options that were chosen", async () => {
    const provider: FeedProviderDef = {
      id: "gh", name: "GitHub Lists", module: "github", enabled: true,
      config: { owner: "o", repo: "r" }, files: [], exclude: [],
    };
    const preview = (format: "plain" | "adblock", domains_as: "exact" | "subdomains", bare_ips: number, sample = "gihub.com") => ({
      format,
      format_options: { domains_as, bare_ips: "ignore" as const, ...(format === "adblock" ? { all_as_dns: true, important_all_as_dns: false } : {}) },
      parse: {
        rule_lines: 12,
        errors: 0,
        bare_ips,
        bare_names: { names: 9, suffixes: 1, samples: [sample], suffix_samples: ["github.io"] },
        ...(format === "adblock" ? { all_rules: { names: 4, important: 3, samples: ["heroagigo.com"], important_samples: ["cloudflare.net"] } } : {}),
      },
    });
    const files = [
      makeFile({ file: "mixed.txt", detect_outcome: "detected", detected_format: "adblock", previews: [preview("adblock", "exact", 2)] }),
      makeFile({
        file: "names.txt",
        detect_outcome: "detected",
        detected_format: "plain",
        detect_candidates: ["plain", "adblock"],
        previews: [preview("plain", "subdomains", 0, "*.exaapi.com"), preview("adblock", "exact", 0, "*.exaapi.com")],
      }),
      makeFile({ file: "ids.rules", detect_outcome: "detected", detected_format: "suricata" }),
    ];
    const api = mockApi([
      { path: "/download-modules", body: [{ id: "github", lists_files: true, formats: ["adblock", "plain", "suricata"] }] },
      { path: "/feed-providers", body: { items: [provider] } },
      { path: "/feed-provider-status", body: { items: [] } },
      { path: "/feed-providers/gh/status", body: makeProviderStatus({ provider: "gh", name: "GitHub Lists", feeds: [] }) },
      {
        path: "/feed-providers/gh/listing",
        body: { items: files, total: files.length, prefixes: [], next_cursor: null, listing: { files: 3, whole: true }, source_version: "1" },
      },
      {
        method: "POST",
        path: "/feed-providers/gh/files/apply",
        body: { added: [], removed: [], ignored: [], unignored: [], bundles_updated: [], outcome: { revision: 2, warnings: [], effects: [] } },
      },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
    ]);
    window.history.replaceState(null, "", "/feed-providers/gh/files");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    for (const f of files) fireEvent.click(await screen.findByRole("checkbox", { name: `Select ${f.file}` }));
    fireEvent.click(screen.getByRole("button", { name: "Add as feeds" }));

    const mixed = screen.getByRole("region", { name: "Preview of mixed.txt" });
    expect(mixed).toHaveTextContent("gihub.com matches, www.gihub.com does not");
    expect(mixed).toHaveTextContent("2 ignored");
    expect(mixed).toHaveTextContent(/\$all, \$document and \$popup rules applied in DNS too\s*4 \(heroagigo\.com…\)/);
    expect(mixed).toHaveTextContent(/\$all, \$document and \$popup rules with \$important applied in browsers only\s*3 \(cloudflare\.net…\)/);
    expect(mixed).toHaveTextContent("1 single labels or public suffixes, always matched exactly (github.io…)");
    expect(screen.getByRole("region", { name: "Preview of names.txt" })).toHaveTextContent("exaapi.com and www.exaapi.com match");
    expect(screen.queryByRole("region", { name: "Preview of ids.rules" })).toBeNull();

    // A list several formats read can be added as another than the detected one.
    expect(screen.queryByRole("combobox", { name: "Format for mixed.txt" })).toBeNull();
    await choose("Format for names.txt", "Adblock");
    expect(screen.getByRole("region", { name: "Preview of names.txt" })).toHaveTextContent("www.exaapi.com matches, exaapi.com does not");

    await choose("Domain matching for new feeds", "The name and its subdomains");
    expect(mixed).toHaveTextContent("gihub.com and www.gihub.com match");
    await choose("Lines with only an address in new feeds", "Block the address");
    expect(mixed).toHaveTextContent("2 blocked");
    // What was chosen for these files is not for the next ones.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    for (const f of files) fireEvent.click(screen.getByRole("checkbox", { name: `Select ${f.file}` }));
    fireEvent.click(screen.getByRole("button", { name: "Add as feeds" }));
    expect(screen.getByRole("region", { name: "Preview of mixed.txt" })).toHaveTextContent("2 ignored");
    await choose("Domain matching for new feeds", "The name and its subdomains");
    await choose("Lines with only an address in new feeds", "Block the address");
    await choose("Lines with only an address in new feeds", "As suggested for each file");
    fireEvent.click(screen.getByRole("button", { name: "Add 3 feeds" }));
    await waitFor(() => {
      const apply = api.calls.find((c) => c.method === "POST" && c.path === "/feed-providers/gh/files/apply");
      expect(apply?.body).toEqual({
        source_version: "1",
        add: [
          { file: "mixed.txt", format: "adblock", feed: { format_options: { domains_as: "subdomains" } } },
          { file: "names.txt", format: "adblock", feed: { format_options: { domains_as: "subdomains" } } },
          { file: "ids.rules", format: "suricata" },
        ],
      });
    });
  });

  it("says before a list is added what of it would do nothing", async () => {
    const provider: FeedProviderDef = {
      id: "gh", name: "GitHub Lists", module: "github", enabled: true,
      config: { owner: "o", repo: "r" }, files: [], exclude: [],
    };
    const preview = (parse: ProviderFile["previews"][number]["parse"]) => ({
      detect_outcome: "detected",
      detected_format: "adblock",
      previews: [{ format: "adblock" as const, format_options: {}, parse }],
    });
    const files = [
      makeFile({ file: "parts.txt", ...preview({ rule_lines: 5, includes: { files: 9, names: ["part-1.txt", "part-2.txt"] } }) }),
      makeFile({ file: "zones.txt", ...preview({ rule_lines: 5, nothing_for_dns: true }) }),
      makeFile({ file: "dnsmasq.conf", detect_outcome: "unsupported", detect_error: "it is a dnsmasq configuration" }),
    ];
    mockApi([
      { path: "/download-modules", body: [{ id: "github", lists_files: true, formats: ["adblock"] }] },
      { path: "/feed-providers", body: { items: [provider] } },
      { path: "/feed-provider-status", body: { items: [] } },
      { path: "/feed-providers/gh/status", body: makeProviderStatus({ provider: "gh", name: "GitHub Lists", feeds: [] }) },
      {
        path: "/feed-providers/gh/listing",
        body: { items: files, total: files.length, prefixes: [], next_cursor: null, listing: { files: 3, whole: true }, source_version: "1" },
      },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
    ]);
    window.history.replaceState(null, "", "/feed-providers/gh/files");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    for (const f of files) fireEvent.click(await screen.findByRole("checkbox", { name: `Select ${f.file}` }));
    expect(screen.getByText("Not supported: it is a dnsmasq configuration")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Add as feeds" }));
    const parts = screen.getByRole("region", { name: "Preview of parts.txt" });
    expect(parts).toHaveTextContent("Their rules are missing: part-1.txt, part-2.txt…");
    expect(parts).not.toHaveTextContent("blocks nothing in DNS");
    const zones = screen.getByRole("region", { name: "Preview of zones.txt" });
    expect(zones).toHaveTextContent("This list blocks nothing in DNS");
    expect(zones).not.toHaveTextContent("includes files");
  });

  it("distinguishes excluded files, offers only what fits the ticked files, and edits the one pattern in Settings (#1280)", async () => {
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
    let profilesFail = true;

    const api = mockApi([
      {
        path: "/profiles",
        pure: true,
        body: () =>
          profilesFail
            ? reply(500, { error: { code: "internal", message: "profiles are away" } })
            : { items: [{ id: "guests", name: "Guests", block: [], allow: [], trial_bundles: ["block-main"] }], next_cursor: null },
      },
      { path: "/download-modules", body: [{ id: "github", lists_files: true, formats: ["adblock", "plain"] }] },
      { path: "/feed-providers", body: () => ({ items: [provider] }) },
      { path: "/feed-provider-status", body: { items: [] } },
      {
        path: "/feed-providers/ex/status",
        body: makeProviderStatus({ provider: "ex", name: "Exclusions Provider", feeds: ["ex-active"] }),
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
          total: 4,
          prefixes: [],
          next_cursor: null,
          listing: { files: 4, whole: true },
          source_version: "1",
        }),
      },
      {
        method: "POST",
        path: "/feed-providers/ex/files/apply",
        body: (c: Call) => {
          const req = c.body as { unignore?: string[] };
          if (req.unignore) {
            provider = {
              ...provider,
              exclude: (provider.exclude ?? []).filter((x) => !req.unignore?.includes(x)),
            };
          }
          return { added: [], removed: [], ignored: [], unignored: req.unignore ?? [], bundles_updated: [], outcome: { revision: 2, warnings: [], effects: [] } };
        },
      },
      {
        method: "PUT",
        path: "/feed-providers/ex",
        body: (c: Call) => {
          provider = c.body as FeedProviderDef;
          return { id: "ex", entity: provider, warnings: [] };
        },
      },
      {
        path: "/feed-providers/ex/resolved",
        body: () => ({ stored: provider, inherited: {}, effective: provider, provenance: {}, revision: JSON.stringify(provider.files) }),
      },
      { path: "/sqs-queues", body: { items: [] } },
      { path: "/secrets", body: { items: [] } },
      { path: "/proxies", body: { items: [] } },
      { path: "/trust-stores", body: { items: [] } },
      { path: "/feeds", body: { items: feeds } },
      { path: "/bundles", body: { items: bundles } },
    ]);

    window.history.replaceState(null, "", "/feed-providers/ex/files");
    const first = render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);

    // 1. Excluded paths show "Excluded", and whether their name or a pattern does it, never "Available".
    const table = await screen.findByRole("table", { name: "Provider files" });
    const ignoredRow = within(table).getByText("lists/ignored.txt").closest("tr")!;
    expect(within(ignoredRow).getByText("Excluded")).toBeVisible();
    expect(within(ignoredRow).getByText("Left out by name")).toBeVisible();
    expect(within(ignoredRow).queryByText("Available")).toBeNull();

    const globRow = within(table).getByText("lists/old.bak").closest("tr")!;
    expect(within(globRow).getByText("Excluded")).toBeVisible();
    expect(within(globRow).getByText(/Left out by lists\/\*\.bak/)).toBeVisible();

    const actions = () =>
      within(screen.getByRole("group", { name: "Selected files" }))
        .getAllByRole("button")
        .map((b) => b.textContent);
    // Only the file's own exclusion can be taken back here.
    fireEvent.click(screen.getByRole("checkbox", { name: "Select lists/ignored.txt" }));
    expect(actions()).toEqual(["Clear", "Stop ignoring", "Add as feed"]);
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));

    // 2. Settings lists the ignored files, each to be taken back there. Patterns are edited with the others, and need a *.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const leaveOut = await screen.findByLabelText<HTMLTextAreaElement>("Files to leave out (optional)");
    expect(leaveOut.value).toBe("lists/*.bak");
    expect(screen.queryByRole("button", { name: "Remove exclusion lists/*.bak" })).toBeNull();
    fireEvent.change(leaveOut, { target: { value: "lists/*.bak\nlists/open.txt" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect((await screen.findAllByText(/To leave out one file, select it under Files/)).length).toBeGreaterThan(0);
    // A new line alone is no edit yet, but the next pattern needs it. Without one it goes when the field is left.
    fireEvent.change(leaveOut, { target: { value: "lists/*.bak" } });
    fireEvent.change(leaveOut, { target: { value: "lists/*.bak\n" } });
    expect(leaveOut).toHaveValue("lists/*.bak\n");
    expect(screen.queryByRole("button", { name: "Apply Changes" })).toBeNull();
    fireEvent.blur(leaveOut);
    expect(leaveOut).toHaveValue("lists/*.bak");
    const named = screen.getByLabelText("Name");
    fireEvent.change(named, { target: { value: "Exclusions Provider " } });
    expect(named).toHaveValue("Exclusions Provider ");
    fireEvent.blur(named);
    expect(named).toHaveValue("Exclusions Provider");
    fireEvent.change(leaveOut, { target: { value: "lists/*.bak\n lists/old-*.txt \n" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(provider.exclude).toEqual(["lists/ignored.txt", "lists/*.bak", "lists/old-*.txt"]));
    fireEvent.click(await screen.findByRole("button", { name: "Remove exclusion lists/ignored.txt" }));
    await waitFor(() => {
      const call = api.calls.find(
        (c) =>
          c.method === "POST" &&
          c.path === "/feed-providers/ex/files/apply" &&
          JSON.stringify(c.body) === JSON.stringify({ unignore: ["lists/ignored.txt"], source_version: "1" }),
      );
      expect(call).toBeDefined();
    });

    // 3. Only what fits the ticked files is offered: an active feed is never ignored.
    fireEvent.click(screen.getByRole("tab", { name: "Files" }));
    const all = await screen.findByRole("checkbox", { name: "Select all files shown" });
    fireEvent.click(all);
    expect(screen.getAllByRole("checkbox", { checked: true })).toHaveLength(5);
    fireEvent.click(all);
    expect(screen.queryByRole("group", { name: "Selected files" })).toBeNull();
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select lists/open.txt" }));
    expect(actions()).toEqual(["Clear", "Ignore", "Add as feed"]);
    fireEvent.click(screen.getByRole("checkbox", { name: "Select lists/active.txt" }));
    expect(actions()).toEqual(["Clear", "Add as feeds"]);
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(screen.queryByRole("group", { name: "Selected files" })).toBeNull();
    fireEvent.click(screen.getByRole("checkbox", { name: "Select lists/old.bak" }));
    expect(actions()).toEqual(["Clear", "Add as feed"]);
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));

    // A feed is removed after a warning that names its bundles. Adding one to a bundle needs the bundle.
    fireEvent.click(screen.getByRole("checkbox", { name: "Select lists/active.txt" }));
    expect(actions()).toEqual(["Clear", "Remove feed", "Add to bundle"]);
    fireEvent.click(screen.getByRole("button", { name: "Add to bundle" }));
    const panel = await screen.findByRole("dialog", { name: "Add to bundle" });
    expect(within(panel).getByRole("button", { name: "Add to bundle" })).toBeDisabled();
    fireEvent.click(within(panel).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    fireEvent.click(screen.getByRole("button", { name: "Remove feed" }));
    expect(await screen.findByText(/Affected bundles: Main block\. Could not check affected profiles\./)).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    profilesFail = false;
    fireEvent.click(screen.getByRole("button", { name: "Remove feed" }));
    const removeDialog = await screen.findByRole("dialog", { name: "Remove 1 feed?" });
    const removeBtn = within(removeDialog).getByRole("button", { name: "Remove feed" });
    expect(await screen.findByText(/Affected bundles: Main block\. Affects 1 profile\./)).toBeVisible();
    fireEvent.click(removeBtn);

    await waitFor(() => {
      const call = api.calls.find(
        (c) =>
          c.method === "POST" &&
          c.path === "/feed-providers/ex/files/apply" &&
          JSON.stringify(c.body) === JSON.stringify({ source_version: "1", remove: ["ex-active"] }),
      );
      expect(call).toBeDefined();
    });

    // 4. The one pattern is a setting of the provider, and keeps what it sets for new feeds.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByText(/New feeds start with format: Adblock, category: security/)).toBeVisible();
    const patInput = screen.getByLabelText("Files to add (optional)");
    const savedBefore = api.calls.filter((c) => c.method === "PUT").length;
    const puts = () => api.calls.filter((c) => c.method === "PUT").slice(savedBefore).map((c) => (c.body as FeedProviderDef).files);
    fireEvent.change(patInput, { target: { value: "lists/one.txt" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect((await screen.findAllByText(/Use \* in every pattern/)).length).toBeGreaterThan(0);
    expect(puts()).toEqual([]);
    fireEvent.change(patInput, { target: { value: "rules/*.txt" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(puts()).toEqual([[{ match: "rules/*.txt", feed: { format: "adblock", category: "security" } }]]));
    await waitFor(() => expect(screen.getByLabelText("Files to add (optional)")).toHaveValue("rules/*.txt"));
    fireEvent.change(screen.getByLabelText("Files to add (optional)"), { target: { value: "" } });
    expect(screen.getByText(/Removes what new feeds start with/)).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(puts().at(-1)).toEqual([]));
    first.unmount();

    // 5. Several patterns are edited together. Each keeps what it sets, also when it is changed on its line.
    provider = {
      ...provider,
      files: [
        { match: "lists/*.txt", feed: { format: "plain", category: "security" } },
        { match: "rules/*.rules", feed: { format: "suricata" } },
      ],
    };
    window.history.replaceState(null, "", "/feed-providers/ex/settings");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    const several = await screen.findByLabelText("Files to add (optional)");
    expect(several).toHaveValue("lists/*.txt\nrules/*.rules");
    expect(screen.getByText(/start with format: Suricata/)).toBeVisible();
    const save = async (text: string, files: unknown[]) => {
      fireEvent.change(screen.getByLabelText("Files to add (optional)"), { target: { value: text } });
      fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
      await waitFor(() => expect(puts().at(-1)).toEqual(files));
      await waitFor(() => expect(screen.queryByRole("button", { name: "Apply Changes" })).not.toBeInTheDocument());
    };
    const plain = { format: "plain", category: "security" };
    await save("lists/*.txt\nrules/**/*.rules\n", [
      { match: "lists/*.txt", feed: plain },
      { match: "rules/**/*.rules", feed: { format: "suricata" } },
    ]);
    await save("lists/*.txt\nrules/**/*.rules\nextra/*.txt\n", [
      { match: "lists/*.txt", feed: plain },
      { match: "rules/**/*.rules", feed: { format: "suricata" } },
      { match: "extra/*.txt" },
    ]);
    // With a line gone as well, nothing says which pattern a new one was: it takes no other's settings.
    await save("lists/*.txt\nmore/*.txt", [{ match: "lists/*.txt", feed: plain }, { match: "more/*.txt" }]);
  });

  it("resets stale file selections on source change and recovers from concurrent 409 source_changed including identical paths (#1427)", async () => {
    let sourceVersion = "1";
    let provider: FeedProviderDef = {
      id: "src",
      name: "Archive Provider",
      module: "http",
      enabled: true,
      config: { url: "https://lists.example/s1.tar", archive: "tar" },
      files: [],
      exclude: [],
    };
    const listingItems = () =>
      sourceVersion === "1"
        ? [makeFile({ file: "only-s1.txt" }), makeFile({ file: "common.txt" })]
        : [makeFile({ file: "only-s2.txt" }), makeFile({ file: "common.txt" })];

    const api = mockApi([
      { path: "/download-modules", body: [{ id: "http", lists_files: true, formats: ["adblock", "hosts", "plain"] }] },
      { path: "/feed-providers", body: () => ({ items: [provider] }) },
      { path: "/feed-provider-status", body: { items: [] } },
      {
        path: "/feed-providers/src/resolved",
        body: () => ({ stored: provider, effective: provider, revision: `rev-${sourceVersion}` }),
      },
      {
        path: "/feed-providers/src/status",
        body: () =>
          makeProviderStatus({
            provider: "src",
            name: "Archive Provider",
            module: "http",
            listing: { files: 2, whole: true },
            source_version: sourceVersion,
          }),
      },
      {
        path: "/feed-providers/src/listing",
        body: () => ({
          items: listingItems(),
          total: 2,
          prefixes: [],
          next_cursor: null,
          listing: { files: 2, whole: true },
          source_version: sourceVersion,
        }),
      },
      {
        method: "PUT",
        path: "/feed-providers/src",
        body: (c: Call) => {
          const next = c.body as FeedProviderDef;
          provider = { ...provider, ...next };
          sourceVersion = "2";
          return { id: "src", entity: provider, warnings: [] };
        },
      },
      {
        method: "POST",
        path: "/feed-providers/src/files/apply",
        body: (c: Call) => {
          const req = c.body as { source_version?: string; ignore?: string[] };
          if (req.source_version !== sourceVersion) {
            return reply(409, {
              error: {
                code: "source_changed",
                message: "this feed provider's source changed since its files were read",
              },
            });
          }
          provider = { ...provider, exclude: [...(provider.exclude ?? []), ...(req.ignore ?? [])] };
          return {
            added: [],
            removed: [],
            ignored: req.ignore ?? [],
            unignored: [],
            bundles_updated: [],
            outcome: { revision: 3, warnings: [], effects: [] },
          };
        },
      },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
      { path: "/sqs-queues", body: { items: [] } },
      { path: "/secrets", body: { items: [] } },
      { path: "/proxies", body: { items: [] } },
      { path: "/trust-stores", body: { items: [] } },
    ]);

    window.history.replaceState(null, "", "/feed-providers/src/files");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);

    // 1. Select a Source 1 file, then switch URL in Settings and save.
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select only-s1.txt" }));

    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    fireEvent.change(await screen.findByLabelText("Download URL"), {
      target: { value: "https://lists.example/s2.tar" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await screen.findByText("Provider saved");

    // Returning to Files must show Source 2's refreshed listing with Source 1's selection cleared.
    fireEvent.click(screen.getByRole("tab", { name: "Files" }));
    expect(await screen.findByText("only-s2.txt")).toBeVisible();
    expect(screen.queryByRole("group", { name: "Selected files" })).toBeNull();

    // 2. Select identical path `common.txt` under source_version "2", then another session changes source to "3".
    fireEvent.click(screen.getByRole("checkbox", { name: "Select common.txt" }));

    sourceVersion = "3";
    provider = { ...provider, config: { url: "https://lists.example/s3.tar", archive: "tar" } };

    fireEvent.click(screen.getByRole("button", { name: "Ignore" }));

    // Core rejects stale source_version with 409 source_changed; UI clears stale selection and refreshes listing.
    expect(await screen.findByText(/provider's source changed/i)).toBeVisible();
    await waitFor(() => {
      expect(screen.queryByRole("group", { name: "Selected files" })).toBeNull();
    });
    expect(provider.exclude).toEqual([]);
    const firstApply = api.calls.find((c) => c.method === "POST" && c.path === "/feed-providers/src/files/apply");
    expect((firstApply?.body as { source_version?: string } | undefined)?.source_version).toBe("2");
  });

  function makeHttpTarProvider(id: string, name: string, url: string): FeedProviderDef {
    return {
      id,
      name,
      module: "http",
      enabled: true,
      config: { url, archive: "tar" },
      files: [],
      exclude: [],
    };
  }

  function makeVanishedApplyHandler(vanishedPath: string, isRemoved: () => boolean, addedFeedId: string) {
    return (c: Call) => {
      const req = c.body as { add?: Array<{ file: string; format?: string }> };
      if (isRemoved() && req.add?.some((item) => item.file === vanishedPath)) {
        const msg = `file "${vanishedPath}" is not in the provider's listing`;
        return reply(422, {
          error: {
            code: "validation",
            message: msg,
            issues: [{ field: "add[1]", code: "unknown_file", message: msg }],
          },
        });
      }
      return {
        added: [addedFeedId],
        removed: [],
        ignored: [],
        unignored: [],
        bundles_updated: [],
        outcome: { revision: 2, warnings: [], effects: [] },
      };
    };
  }

  function baseHttpTarRoutes(provider: FeedProviderDef) {
    return [
      { path: "/download-modules", body: [{ id: "http", lists_files: true, formats: ["adblock", "hosts", "plain"] }] },
      { path: "/feed-providers", body: { items: [provider] } },
      { path: "/feed-provider-status", body: { items: [] } },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
    ];
  }

  it("allows individually removing a vanished file without losing manual formats on surviving files while keeping filtered/paged selections (#1427)", async () => {
    let vanishRemoved = false;
    const provider = makeHttpTarProvider("ghost", "Ghost Provider", "https://lists.example/archive.tar");
    const api = mockApi([
      ...baseHttpTarRoutes(provider),
      {
        path: "/feed-providers/ghost/status",
        body: makeProviderStatus({
          provider: "ghost",
          name: "Ghost Provider",
          module: "http",
          listing: { files: 2, whole: true },
        }),
      },
      {
        path: "/feed-providers/ghost/listing",
        body: (c: Call) => {
          const q = (c.query.get("q") ?? "").toLowerCase();
          const all = vanishRemoved
            ? [makeFile({ file: "dir/keep.txt" })]
            : [makeFile({ file: "dir/keep.txt" }), makeFile({ file: "dir/vanish.txt" })];
          const items = all.filter((f) => f.file.toLowerCase().includes(q));
          return {
            items,
            total: items.length,
            prefixes: [],
            next_cursor: null,
            listing: { files: all.length, whole: true },
            source_version: "1",
          };
        },
      },
      {
        method: "POST",
        path: "/feed-providers/ghost/files/apply",
        body: makeVanishedApplyHandler("dir/vanish.txt", () => vanishRemoved, "ghost-keep"),
      },
    ]);

    window.history.replaceState(null, "", "/feed-providers/ghost/files");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);

    // Select both files and set manual formats.
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select dir/keep.txt" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Select dir/vanish.txt" }));
    fireEvent.click(screen.getByRole("button", { name: "Add as feeds" }));
    await choose("Format for dir/keep.txt", "Adblock");
    await choose("Format for dir/vanish.txt", "Hosts");

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    fireEvent.change(screen.getByRole("searchbox", { name: "Search files" }), { target: { value: "nowhere" } });
    expect(await screen.findByText("No matching files.")).toBeVisible();

    // Filtering out dir/keep.txt with a non-matching query must NOT mark it missing.
    fireEvent.change(screen.getByRole("searchbox", { name: "Search files" }), { target: { value: "vanish" } });
    await waitFor(() => {
      expect(screen.queryByRole("checkbox", { name: "Select dir/keep.txt" })).toBeNull();
    });
    expect(screen.queryByText(/no longer in this provider's listing/i)).toBeNull();

    // Now dir/vanish.txt disappears from the listing and the user refreshes via search "dir/".
    vanishRemoved = true;
    fireEvent.change(screen.getByRole("searchbox", { name: "Search files" }), { target: { value: "dir/" } });
    await waitFor(() => {
      expect(screen.queryByRole("checkbox", { name: "Select dir/vanish.txt" })).toBeNull();
      expect(screen.getByRole("checkbox", { name: "Select dir/keep.txt" })).toBeChecked();
    });

    // Vanished file is flagged and individually removable without discarding dir/keep.txt's manual format.
    fireEvent.click(screen.getByRole("button", { name: "Add as feeds" }));
    expect(await screen.findByText("Not in listing")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Unselect dir/vanish.txt" }));

    expect(screen.getByRole("dialog", { name: "Add 1 feed" })).toBeVisible();
    expect(screen.getByRole("combobox", { name: "Format for dir/keep.txt" })).toHaveTextContent("Adblock");

    fireEvent.click(screen.getByRole("button", { name: "Add 1 feed" }));
    await waitFor(() => {
      const apply = api.calls.find((c) => c.method === "POST" && c.path === "/feed-providers/ghost/files/apply");
      expect(apply?.body).toEqual({
        source_version: "1",
        add: [{ file: "dir/keep.txt", format: "adblock" }],
      });
    });
  });

  it("starts a status filter on the first page, also from the Overview, and has Core read all pages for it", async () => {
    const provider = makeHttpTarProvider("paged", "Paged Provider", "https://lists.example/paged.tar");
    const page = (file: string, next_cursor: string | null) =>
      ({ items: [makeFile({ file, feed: "f1" })], total: 2, prefixes: [], next_cursor, listing: { files: 2, whole: true }, source_version: "1" });
    const api = mockApi([
      ...baseHttpTarRoutes(provider),
      { path: "/feed-providers/paged/status", body: makeProviderStatus({ provider: "paged", name: "Paged Provider", module: "http", pending_review: 1, source_version: "1" }) },
      {
        path: "/feed-providers/paged/discoveries",
        body: { pending: [{ feed: "f1", file: "a.txt", name: "A", discovered_at: null, reopened: false, alert: null }], reviewed: 0, skipped: { provider_cap: 0, install_limit: 0, pending: 0, cap: 50, limit: 100 } },
      },
      { path: "/feed-providers/paged/listing", body: (c: Call) => (c.query.has("cursor") ? page("b.txt", null) : page("a.txt", "a2V5")) },
    ]);
    window.history.replaceState(null, "", "/feed-providers/paged/files");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    const asked = () => Object.fromEntries(api.calls.filter((c) => c.path.endsWith("/listing")).at(-1)?.query ?? []);
    const secondPage = async () => {
      const next = await screen.findByRole("button", { name: "Next files page" });
      await waitFor(() => expect(next).toBeEnabled());
      fireEvent.click(next);
      await screen.findByRole("checkbox", { name: "Select b.txt" });
    };
    await secondPage();
    await choose("Filter file status", "Feeds");
    await screen.findByRole("checkbox", { name: "Select a.txt" });
    expect(asked()).toEqual({ status: "feed", limit: "50" });
    await secondPage();
    expect(asked()).toEqual({ status: "feed", limit: "50", cursor: "a2V5" });
    // The address can lose the filter without a click on it, as on the way back from another tab.
    act(() => {
      window.history.replaceState(null, "", "/feed-providers/paged/files");
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    await screen.findByRole("checkbox", { name: "Select a.txt" });
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
    fireEvent.click(await screen.findByRole("button", { name: "Review in Files" }));
    await waitFor(() => expect(asked()).toEqual({ status: "pending_review", limit: "50" }));
  });

  it("flags an off-page vanished file on 422 unknown_file and recovers without discarding surviving page selections or manual formats (#1427)", async () => {
    const page2Cursor = Buffer.from("kp1/keep.txt", "utf8").toString("base64url");
    let page2Removed = false;
    const provider = makeHttpTarProvider("paged", "Paged Provider", "https://lists.example/paged.tar");
    const api = mockApi([
      ...baseHttpTarRoutes(provider),
      {
        path: "/feed-providers/paged/status",
        body: makeProviderStatus({
          provider: "paged",
          name: "Paged Provider",
          module: "http",
          listing: { files: 2, whole: true },
          source_version: "1",
        }),
      },
      {
        path: "/feed-providers/paged/listing",
        body: (c: Call) => {
          if (c.query.get("status") === "excluded") {
            return { items: [], total: 0, prefixes: [], next_cursor: null, listing: { files: 2, whole: true }, source_version: "1" };
          }
          if (c.query.get("cursor") === page2Cursor) {
            return {
              items: page2Removed ? [] : [makeFile({ file: "p2/vanish.txt" })],
              total: page2Removed ? 1 : 2,
              prefixes: [],
              next_cursor: null,
              listing: { files: page2Removed ? 1 : 2, whole: true },
              source_version: "1",
            };
          }
          return {
            items: [makeFile({ file: "p1/keep.txt" })],
            total: page2Removed ? 1 : 2,
            prefixes: [],
            next_cursor: page2Cursor,
            listing: { files: page2Removed ? 1 : 2, whole: true },
            source_version: "1",
          };
        },
      },
      {
        method: "POST",
        path: "/feed-providers/paged/files/apply",
        body: makeVanishedApplyHandler("p2/vanish.txt", () => page2Removed, "paged-p1-keep"),
      },
    ]);

    window.history.replaceState(null, "", "/feed-providers/paged/files");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);

    // Select p1/keep.txt on page 1, go to page 2, select p2/vanish.txt, return to page 1.
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select p1/keep.txt" }));
    // The listing size and cursor disagree. A page count would be misleading.
    expect(screen.getByText("Page 1 · 1 shown")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Next files page" }));
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select p2/vanish.txt" }));
    await choose("Filter file status", "Excluded");
    expect(await screen.findByText("No files match the selected status filter.")).toBeVisible();
    // They are left out by the filter, not gone from the source.
    fireEvent.click(screen.getByRole("button", { name: "Add as feeds" }));
    expect(screen.queryByText("Not in listing")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await choose("Filter file status", "All");
    fireEvent.click(await screen.findByRole("button", { name: "Previous files page" }));
    await screen.findByRole("checkbox", { name: "Select p1/keep.txt" });

    // Open Add and choose manual formats; p2/vanish.txt is off-page so must NOT be falsely flagged yet.
    fireEvent.click(screen.getByRole("button", { name: "Add as feeds" }));
    expect(screen.queryByText("Not in listing")).toBeNull();
    await choose("Format for p1/keep.txt", "Adblock");
    await choose("Format for p2/vanish.txt", "Hosts");

    // p2/vanish.txt disappears upstream; applying from page 1 hits 422 unknown_file.
    page2Removed = true;
    fireEvent.click(screen.getByRole("button", { name: "Add 2 feeds" }));

    expect(await screen.findByText("Not in listing")).toBeVisible();
    expect(screen.getByRole("button", { name: "Add 2 feeds" })).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    // With only vanished files selected there is nothing to probe, not the whole page.
    fireEvent.click(screen.getByRole("checkbox", { name: "Select p1/keep.txt" }));
    expect(screen.queryByRole("button", { name: "Probe formats" })).toBeNull();
    fireEvent.click(screen.getByRole("checkbox", { name: "Select p1/keep.txt" }));

    // Remove unavailable preserves p1/keep.txt and its Adblock manual format.
    fireEvent.click(screen.getByRole("button", { name: /Remove unavailable \(1\)/ }));
    expect(screen.getByText("1 selected")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Add as feed" }));
    expect(screen.getByRole("combobox", { name: "Format for p1/keep.txt" })).toHaveTextContent("Adblock");
    expect(screen.getByRole("button", { name: "Add 1 feed" })).toBeEnabled();

    fireEvent.click(screen.getByRole("button", { name: "Add 1 feed" }));
    await waitFor(() => {
      const applyCalls = api.calls.filter((c) => c.method === "POST" && c.path === "/feed-providers/paged/files/apply");
      expect(applyCalls).toHaveLength(2);
      expect(applyCalls[1]?.body).toEqual({
        source_version: "1",
        add: [{ file: "p1/keep.txt", format: "adblock" }],
      });
    });
  });

  it("rebinds source_version on a subsequent selection after apply even when status is unavailable (#1427)", async () => {
    let sourceVersion = "1";
    const provider = makeHttpTarProvider("rebind", "Rebind Provider", "https://lists.example/rebind.tar");
    const api = mockApi([
      ...baseHttpTarRoutes(provider),
      {
        path: "/feed-providers/rebind/status",
        body: () => reply(500, { error: { code: "internal", message: "status unavailable" } }),
      },
      {
        path: "/feed-providers/rebind/listing",
        body: () => ({
          items: [
            makeFile({
              file: sourceVersion === "1" ? "v1.txt" : "v2.txt",
              detect_outcome: "detected",
              detected_format: "adblock",
            }),
          ],
          total: 1,
          prefixes: [],
          next_cursor: null,
          listing: { files: 1, whole: true },
          source_version: sourceVersion,
        }),
      },
      {
        method: "POST",
        path: "/feed-providers/rebind/files/apply",
        body: () => ({
          added: [],
          removed: [],
          ignored: [sourceVersion === "1" ? "v1.txt" : "v2.txt"],
          unignored: [],
          bundles_updated: [],
          outcome: { revision: 2, warnings: [], effects: [] },
        }),
      },
    ]);

    const qc = makeQueryClient({ retry: false });
    window.history.replaceState(null, "", "/feed-providers/rebind/files");
    render(<LiveApp queryClient={qc} />);

    fireEvent.click(await screen.findByRole("checkbox", { name: "Select v1.txt" }));
    fireEvent.click(screen.getByRole("button", { name: "Ignore" }));

    await waitFor(() => {
      const applyCalls = api.calls.filter((c) => c.method === "POST" && c.path === "/feed-providers/rebind/files/apply");
      expect(applyCalls).toHaveLength(1);
      expect(applyCalls[0]?.body).toEqual({ source_version: "1", ignore: ["v1.txt"] });
    });

    // The selection goes once the answer is in.
    await waitFor(() => expect(screen.getByRole("checkbox", { name: "Select v1.txt" })).not.toBeChecked());
    // Source changes to v2 while /status remains unavailable; next selection must bind to v2.
    sourceVersion = "2";
    await qc.invalidateQueries({ queryKey: ["feed-providers", "rebind", "listing"] });
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select v2.txt" }));
    fireEvent.click(screen.getByRole("button", { name: "Ignore" }));

    await waitFor(() => {
      const applyCalls = api.calls.filter((c) => c.method === "POST" && c.path === "/feed-providers/rebind/files/apply");
      expect(applyCalls).toHaveLength(2);
      expect(applyCalls[1]?.body).toEqual({ source_version: "2", ignore: ["v2.txt"] });
    });
  });

  it("keeps a file ticked while an earlier one is ignored, and unticks that one", async () => {
    let releaseApply!: () => void;
    const held = new Promise<void>((resolve) => {
      releaseApply = resolve;
    });
    const provider = makeHttpTarProvider("slow", "Slow Provider", "https://lists.example/slow.tar");
    const api = mockApi([
      ...baseHttpTarRoutes(provider),
      { path: "/feed-providers/slow/status", body: makeProviderStatus({ provider: "slow", name: "Slow Provider", module: "http" }) },
      {
        path: "/feed-providers/slow/listing",
        body: {
          items: [
            makeFile({ file: "first.txt", detect_outcome: "detected", detected_format: "adblock" }),
            makeFile({ file: "second.txt" }),
          ],
          total: 2,
          prefixes: [],
          next_cursor: null,
          listing: { files: 2, whole: true },
          source_version: "1",
        },
      },
      {
        method: "POST",
        path: "/feed-providers/slow/files/apply",
        body: async () => {
          await held;
          return {
            added: [],
            removed: [],
            ignored: [],
            unignored: [],
            bundles_updated: [],
            outcome: { revision: 2, warnings: [], effects: [] },
          };
        },
      },
    ]);
    const applyCalls = () => api.calls.filter((c) => c.method === "POST" && c.path === "/feed-providers/slow/files/apply");

    window.history.replaceState(null, "", "/feed-providers/slow/files");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);

    fireEvent.click(await screen.findByRole("checkbox", { name: "Select first.txt" }));
    fireEvent.click(screen.getByRole("button", { name: "Ignore" }));
    await waitFor(() => expect(applyCalls()).toHaveLength(1));

    fireEvent.click(screen.getByRole("checkbox", { name: "Select second.txt" }));
    releaseApply();

    await waitFor(() => expect(screen.getByRole("checkbox", { name: "Select first.txt" })).not.toBeChecked());
    expect(screen.getByRole("checkbox", { name: "Select second.txt" })).toBeChecked();
    const ignore = screen.getByRole("button", { name: "Ignore" });
    await waitFor(() => expect(ignore).toBeEnabled());
    fireEvent.click(ignore);
    await waitFor(() => expect(applyCalls()).toHaveLength(2));
    expect(applyCalls()[1]?.body).toEqual({ source_version: "1", ignore: ["second.txt"] });
  });
});
