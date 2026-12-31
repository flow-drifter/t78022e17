import { PARTNER_THREATS } from "../demo/ids";
// Regression tests for issue #1018:
// - FeedSettings validating imports against the final draft format_options (including Include subdomains)
//   for existing and new feeds, while preserving provider and MISP type checks and leaving state intact on rejection.
// - Feed policy Change limit (%) keeping input value, Hold over summary, and persisted max_change_ratio in agreement,
//   including for very small values like 0.000000001% and after reopening.
import { useState } from "react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { FeedSettings } from "./actions";
import type { DetailProps } from "./inventory";
import { preset, session, type Data, type Go, type SelectTab, type Session } from "./model";

const noopLink = () => ({ href: "#", onClick: () => {} });

afterEach(() => {
  cleanup();
});

function makeCtx(params: {
  demo: Session;
  data: Data;
  nameDraft: [string, (value: string) => void];
  go?: Go;
  onChanged?: (msg: string) => void;
}): DetailProps {
  const noopGo: Go = Object.assign(() => {}, { link: noopLink, list: () => {} });
  const noopTab: SelectTab = Object.assign(() => {}, { link: noopLink });
  return {
    openTrial: () => {},
    createDependency: () => {},
    duplicate: noopLink,
    healthSource: ["all", () => {}],
    nameDraft: params.nameDraft,
    data: params.data,
    go: params.go ?? noopGo,
    range: preset(24),
    tab: "Settings",
    setTab: noopTab,
    overridesOnly: false,
    toggleOverrides: () => {},
    demo: params.demo,
    changed: (msg) => params.onChanged?.(msg),
  };
}

function ExistingFeedHarness({
  demo,
  feedId,
  onChanged,
}: {
  demo: Session;
  feedId: string;
  onChanged?: (msg: string) => void;
}) {
  const [, setTick] = useState(0);
  const data = demo.read();
  const feed = data.feeds.find((f) => f.id === feedId)!;
  const nameDraft = useState(feed.name);
  const ctx = makeCtx({
    demo,
    data,
    nameDraft,
    onChanged: (msg) => {
      setTick((n) => n + 1);
      onChanged?.(msg);
    },
  });
  return <FeedSettings feed={feed} ctx={ctx} />;
}

function NewFeedHarness({
  demo,
  initialName = "",
  onGo,
  onChanged,
}: {
  demo: Session;
  initialName?: string;
  onGo?: (page: string, id?: string) => void;
  onChanged?: (msg: string) => void;
}) {
  const [, setTick] = useState(0);
  const data = demo.read();
  const nameDraft = useState(initialName);
  const go: Go = Object.assign(
    (page: string, id?: string) => {
      onGo?.(page, id);
    },
    { link: noopLink, list: () => {} },
  );
  const ctx = makeCtx({
    demo,
    data,
    nameDraft,
    go,
    onChanged: (msg) => {
      setTick((n) => n + 1);
      onChanged?.(msg);
    },
  });
  return <FeedSettings ctx={ctx} cancelNew={() => {}} />;
}

function plainJsonExport(domainsAs: "exact" | "subdomains" | undefined, entries: string[], withBom = false) {
  const format_options = domainsAs ? { domains_as: domainsAs } : {};
  const body = JSON.stringify({
    picket_feed_export: 1,
    feed: { format: "plain", format_options },
    entries: entries.map((raw) => ({ raw })),
  });
  return withBom ? "\ufeff" + body : body;
}

async function selectChoice(label: string, option: string) {
  fireEvent.click(screen.getByRole("combobox", { name: label }));
  const opt = await screen.findByRole("option", { name: option });
  fireEvent.pointerDown(opt);
  fireEvent.pointerUp(opt);
  fireEvent.click(opt);
  await waitFor(() => expect(screen.queryByRole("listbox")).not.toBeInTheDocument());
}

describe("New feed ownership", () => {
  it("checks typed provider paths at creation even outside the form", () => {
    const demo = session();
    const feed = { id: "extra", name: "Another feed", provider: "hagezi", format: "adblock" } as const;
    expect(() => demo.createFeed({ ...feed, file: "  adblock/light.txt  " })).toThrow(/already uses/);
    expect(() => demo.createFeed({ ...feed, file: "  " })).toThrow(/file/);
    expect(() => demo.createFeed({ ...feed, provider: PARTNER_THREATS })).toThrow(/file/);
    expect(demo.read().feeds.some((f) => f.id === feed.id)).toBe(false);
  });

  it.each([
    ["Partner threat list", ""],
    ["HaGeZi", "  adblock/light.txt  "],
  ])("rejects a second feed for the same %s file even under a new name", async (source, file) => {
    const demo = session();
    const onGo = vi.fn();
    render(<NewFeedHarness demo={demo} initialName="Another feed" onGo={onGo} />);
    await selectChoice("Source", source);
    if (file) fireEvent.change(screen.getByLabelText("Repository file"), { target: { value: file } });
    fireEvent.click(screen.getByRole("button", { name: "Create feed" }));
    expect(onGo).not.toHaveBeenCalled();
    expect(demo.read().feeds.some((f) => f.name === "Another feed")).toBe(false);
    expect(screen.getByText(/already uses this provider file/i)).toBeInTheDocument();
  });

  it("stores a new path trimmed and allows independent manual feeds", async () => {
    const demo = session();
    render(<NewFeedHarness demo={demo} initialName="Another feed" />);
    await selectChoice("Source", "HaGeZi");
    fireEvent.change(screen.getByLabelText("Repository file"), { target: { value: "  adblock/native.apple.txt  " } });
    fireEvent.click(screen.getByRole("button", { name: "Create feed" }));
    expect(demo.read().feeds.find((f) => f.name === "Another feed")).toMatchObject({
      provider: "hagezi", file: "adblock/native.apple.txt",
    });
    demo.createFeed({ id: "manual-new", name: "Another manual feed", format: "plain" });
    expect(demo.read().feeds.some((f) => f.id === "manual-new")).toBe(true);
  });
});

describe("FeedSettings draft validation for imports", () => {
  it("validates Plain exports against the updated Include subdomains draft for an existing feed and keeps state intact on rejection", () => {
    const demo = session();
    demo.createFeed({
      id: "plain-manual",
      name: "Plain manual",
      format: "plain",
      category: "mixed",
      enabled: true,
      provider: null,
      file: null,
    });
    demo.importRules("plain-manual", [{ text: "existing.example", name: "existing.example", does: "block" }], true, "existing.example\n");

    const onChanged = vi.fn();
    render(<ExistingFeedHarness demo={demo} feedId="plain-manual" onChanged={onChanged} />);

    // Toggle Include subdomains ON, then attempt to import an exact-match Plain export.
    fireEvent.click(screen.getByRole("switch", { name: "Include subdomains" }));
    fireEvent.click(screen.getByRole("button", { name: "Import" }));
    fireEvent.change(screen.getByLabelText("One rule per line"), {
      target: { value: plainJsonExport("exact", ["mismatched.example"]) },
    });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(screen.getByRole("alert")).toHaveTextContent(/format_options\.domains_as/);
    expect(onChanged).not.toHaveBeenCalled();
    expect(demo.feedSettings("plain-manual").format_options?.domains_as).toBeUndefined();
    expect(demo.read().rules.filter((r) => r.feed === "plain-manual").map((r) => r.text)).toEqual(["existing.example"]);

    // Replacing the import text with a BOM-prefixed subdomains Plain export succeeds and saves both changes.
    fireEvent.change(screen.getByLabelText("One rule per line"), {
      target: { value: plainJsonExport("subdomains", ["added.example"], true) },
    });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(onChanged).toHaveBeenCalledWith("Changes saved");
    expect(demo.feedSettings("plain-manual").format_options?.domains_as).toBe("subdomains");
    expect(demo.read().rules.filter((r) => r.feed === "plain-manual").map((r) => r.text)).toEqual([
      "existing.example",
      "added.example",
    ]);

    // Turning Include subdomains back OFF rejects a subdomains export and leaves the saved state intact.
    fireEvent.click(screen.getByRole("switch", { name: "Include subdomains" }));
    fireEvent.click(screen.getByRole("button", { name: "Import" }));
    fireEvent.change(screen.getByLabelText("One rule per line"), {
      target: { value: plainJsonExport("subdomains", ["should-not-import.example"]) },
    });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(screen.getByRole("alert")).toHaveTextContent(/format_options\.domains_as/);
    expect(demo.feedSettings("plain-manual").format_options?.domains_as).toBe("subdomains");
    expect(demo.read().rules.filter((r) => r.feed === "plain-manual").map((r) => r.text)).toEqual([
      "existing.example",
      "added.example",
    ]);
  });

  it("validates Plain exports against draft Include subdomains for a new feed and keeps comments-only creation working", async () => {
    const demo = session();
    const beforeCount = demo.read().feeds.length;
    const onGo = vi.fn();

    render(<NewFeedHarness demo={demo} initialName="New Plain" onGo={onGo} />);

    // Select Plain format and enable Include subdomains.
    await selectChoice("Format", "Plain");
    fireEvent.click(screen.getByRole("switch", { name: "Include subdomains" }));

    // Importing an exact-match export must fail without creating a feed.
    fireEvent.change(screen.getByLabelText("One rule per line"), {
      target: { value: plainJsonExport(undefined, ["exact.example"]) },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create feed" }));

    expect(screen.getByRole("alert")).toHaveTextContent(/format_options\.domains_as/);
    expect(demo.read().feeds).toHaveLength(beforeCount);
    expect(onGo).not.toHaveBeenCalled();

    // Importing a subdomains export creates the feed with domains_as: "subdomains" and imports the rule.
    fireEvent.change(screen.getByLabelText("One rule per line"), {
      target: { value: plainJsonExport("subdomains", ["sub.example"]) },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create feed" }));

    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(onGo).toHaveBeenCalledTimes(1);
    const createdId = onGo.mock.calls[0]?.[1] as string;
    const created = demo.read().feeds.find((f) => f.id === createdId);
    expect(created?.format_options?.domains_as).toBe("subdomains");
    expect(demo.read().rules.filter((r) => r.feed === createdId).map((r) => r.text)).toEqual(["sub.example"]);

    // Comments-only plain list still works when creating a new manual feed with draft format_options.
    cleanup();
    const onGoComments = vi.fn();
    render(<NewFeedHarness demo={demo} initialName="Comments Only Plain" onGo={onGoComments} />);
    await selectChoice("Format", "Plain");
    fireEvent.click(screen.getByRole("switch", { name: "Include subdomains" }));
    fireEvent.change(screen.getByLabelText("One rule per line"), {
      target: { value: "# header comment only\n" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create feed" }));

    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(onGoComments).toHaveBeenCalledTimes(1);
    const commentsId = onGoComments.mock.calls[0]?.[1] as string;
    expect(demo.read().feeds.find((f) => f.id === commentsId)?.source).toBe("# header comment only\n");
  });

  it("preserves provider export and MISP type checks and leaves previous state intact on rejection", () => {
    const demo = session();
    const providerFeedId = "provider-plain";
    demo.createFeed({
      id: providerFeedId,
      name: "Provider plain",
      format: "plain",
      category: "security",
      enabled: true,
      provider: "hagezi",
      file: "domains/plain.txt",
    });
    const initialProviderDomainsAs = demo.feedSettings(providerFeedId).format_options?.domains_as;
    const initialProviderRules = demo.read().rules.filter((r) => r.feed === providerFeedId).map((r) => r.text);

    render(<ExistingFeedHarness demo={demo} feedId={providerFeedId} />);
    fireEvent.click(screen.getByRole("switch", { name: "Include subdomains" }));
    fireEvent.click(screen.getByRole("button", { name: "Import" }));
    fireEvent.change(screen.getByLabelText("Picket export"), {
      target: { value: "raw-non-export.example" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(screen.getByRole("alert")).toHaveTextContent(/Provider feeds require a Picket export/);
    expect(demo.feedSettings(providerFeedId).format_options?.domains_as).toBe(initialProviderDomainsAs);
    expect(demo.read().rules.filter((r) => r.feed === providerFeedId).map((r) => r.text)).toEqual(initialProviderRules);

    // Mismatched domains_as on a provider Plain export is also rejected without mutating settings.
    fireEvent.change(screen.getByLabelText("Picket export"), {
      target: { value: plainJsonExport("exact", ["wrong-option.example"]) },
    });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(screen.getByRole("alert")).toHaveTextContent(/format_options\.domains_as/);
    expect(demo.feedSettings(providerFeedId).format_options?.domains_as).toBe(initialProviderDomainsAs);

    // Existing MISP feed retains MISP type merge check and accepts BOM-prefixed matching MISP lists.
    cleanup();
    demo.createFeed({
      id: "misp-manual",
      name: "MISP manual",
      format: "misp-warninglist",
      category: "security",
      enabled: true,
      provider: null,
      file: null,
    });
    demo.importRules(
      "misp-manual",
      [{ text: "safe.example", name: "safe.example", does: "block", mispType: "hostname" }],
      true,
    );

    render(<ExistingFeedHarness demo={demo} feedId="misp-manual" />);
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Renamed MISP" } });
    fireEvent.click(screen.getByRole("button", { name: "Import" }));
    fireEvent.change(screen.getByLabelText("MISP warning list (JSON)"), {
      target: { value: "\ufeff" + JSON.stringify({ name: "CIDR list", type: "cidr", list: ["192.0.2.0/24"] }) },
    });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(screen.getByRole("alert")).toHaveTextContent(/same MISP type/);
    expect(demo.read().feeds.find((f) => f.id === "misp-manual")?.name).toBe("MISP manual");
    expect(demo.read().rules.filter((r) => r.feed === "misp-manual").map((r) => r.text)).toEqual(["safe.example"]);

    // Matching BOM-prefixed hostname MISP list merges cleanly and saves the name change.
    fireEvent.change(screen.getByLabelText("MISP warning list (JSON)"), {
      target: { value: "\ufeff" + JSON.stringify({ name: "Host list", type: "hostname", list: ["other.example"] }) },
    });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(demo.read().feeds.find((f) => f.id === "misp-manual")?.name).toBe("Renamed MISP");
    expect(demo.read().rules.filter((r) => r.feed === "misp-manual").map((r) => r.text)).toEqual([
      "safe.example",
      "other.example",
    ]);
  });
});

describe("Feed policy change limit precision", () => {
  it("keeps input, Hold over summary, and persisted ratio in agreement for 0.000000001% before and after reopening", () => {
    const demo = session();
    const { unmount } = render(<ExistingFeedHarness demo={demo} feedId="hagezi-adblock-pro" />);

    const limitInput = screen.getByLabelText<HTMLInputElement>("Change limit (%)");
    expect(limitInput.value).toBe("50");
    expect(screen.getByText("Hold over 50%")).toBeInTheDocument();

    fireEvent.change(limitInput, { target: { value: "0.000000001" } });
    expect(limitInput.valueAsNumber).toBe(1e-9);
    expect(limitInput.value).toBe("0.000000001");
    expect(screen.getByText("Hold over 1e-9%")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(demo.feedSettings("hagezi-adblock-pro").update_gates?.max_change_ratio).toBe(1e-11);
    expect(demo.read().feeds.find((f) => f.id === "hagezi-adblock-pro")?.update_gates?.max_change_ratio).toBe(1e-11);

    // Reopen the feed settings and verify input, summary, and persisted ratio still agree.
    unmount();
    render(<ExistingFeedHarness demo={demo} feedId="hagezi-adblock-pro" />);
    const reopenedInput = screen.getByLabelText<HTMLInputElement>("Change limit (%)");
    expect(reopenedInput.value).toBe("1e-9");
    expect(reopenedInput.valueAsNumber).toBe(1e-9);
    expect(screen.getByText("Hold over 1e-9%")).toBeInTheDocument();
    expect(demo.feedSettings("hagezi-adblock-pro").update_gates?.max_change_ratio).toBe(1e-11);
  });

  it("preserves intermediate decimal zeros while typing percentages character by character", () => {
    const demo = session();
    render(<ExistingFeedHarness demo={demo} feedId="hagezi-adblock-pro" />);
    const limitInput = screen.getByLabelText<HTMLInputElement>("Change limit (%)");

    for (const [steps, expectedRatio] of [
      [["0", "0.0", "0.05"], 0.0005],
      [["1", "12", "12.0", "12.05"], 0.1205],
      [["0", "0.0", "0.00000000", "0.000000001"], 1e-11],
    ] as const) {
      for (const value of steps) {
        fireEvent.change(limitInput, { target: { value } });
        expect(limitInput.value).toBe(value);
      }
      fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
      expect(demo.feedSettings("hagezi-adblock-pro").update_gates?.max_change_ratio).toBe(expectedRatio);
    }
  });

  it("avoids floating-point drift on decimal percentages and keeps underflow consistent with zero", () => {
    const demo = session();
    const { unmount } = render(<ExistingFeedHarness demo={demo} feedId="hagezi-adblock-pro" />);
    const limitInput = screen.getByLabelText<HTMLInputElement>("Change limit (%)");

    for (const [percent, ratio] of [
      ["14", 0.14],
      ["29", 0.29],
      ["0", 0],
      ["12.5", 0.125],
    ] as const) {
      fireEvent.change(limitInput, { target: { value: percent } });
      expect(limitInput.value).toBe(percent);
      expect(screen.getByText(`Hold over ${percent}%`)).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
      expect(demo.feedSettings("hagezi-adblock-pro").update_gates?.max_change_ratio).toBe(ratio);
    }

    // Even when a subnormal input underflows to 0 as a ratio, display, summary, and persisted ratio all agree on 0.
    fireEvent.change(limitInput, { target: { value: "1e-323" } });
    expect(limitInput.value).toBe("0");
    expect(screen.getByText("Hold over 0%")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(demo.feedSettings("hagezi-adblock-pro").update_gates?.max_change_ratio).toBe(0);

    unmount();
    render(<ExistingFeedHarness demo={demo} feedId="hagezi-adblock-pro" />);
    expect(screen.getByLabelText<HTMLInputElement>("Change limit (%)").value).toBe("0");
    expect(screen.getByText("Hold over 0%")).toBeInTheDocument();
  });
});
