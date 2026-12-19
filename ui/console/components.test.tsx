// Component tests for redesigned console views: Browser integration, Backup, LAN CA,
// System status, TimePicker, draft discard prompts, and revealSetting focus handling.
import { useState } from "react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { Administration } from "./administration";
import { BrowserIntegration } from "./browser";
import { hasDraft, useDiscardPrompt } from "./drafts";
import { coreHosts, preset, session, type Go } from "./model";
import { TimePicker } from "./period";
import { ListSearch } from "./primitives";
import { Backup, LanCA } from "./recovery";
import { revealSetting } from "./setting-search";
import { SystemStatus } from "./status";

const noopGo: Go = Object.assign(() => {}, {
  link: () => ({ href: "#", onClick: () => {} }),
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "/");
});

describe("BrowserIntegration, Backup, LanCA, and SystemStatus components", () => {
  it("renders Brave and Firefox extension entries, DoH address, and toggles DNS-pruned vs Full browser lists", () => {
    const data = session().read();
    render(<BrowserIntegration data={data} />);

    expect(screen.getByRole("heading", { name: "Picket extension" })).toBeInTheDocument();
    expect(screen.getByText("Brave")).toBeInTheDocument();
    expect(screen.getByText("Firefox")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy DoH URL" })).toBeInTheDocument();

    const prunedBtn = screen.getByRole("button", { name: "DNS-pruned" });
    const fullBtn = screen.getByRole("button", { name: "Full" });
    expect(prunedBtn).toHaveAttribute("aria-pressed", "true");
    expect(fullBtn).toHaveAttribute("aria-pressed", "false");
    fireEvent.click(fullBtn);
    expect(fullBtn).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("button", { name: "Copy subscription URL" })).toBeInTheDocument();
  });

  it("renders available Brave ZIP and Firefox Unsigned XPI downloads with SHA-256 checksums, unsigned Firefox precautions, and HTTP warning", async () => {
    const braveSha = "a".repeat(64);
    const firefoxSha = "b".repeat(64);
    const actual = await vi.importActual<typeof import("virtual:review-data")>("virtual:review-data");
    vi.resetModules();
    vi.doMock("virtual:review-data", () => ({
      ...actual,
      extensions: [
        {
          browser: "brave",
          file: "picket-brave-1.2.0.zip",
          version: "1.2.0",
          sha256: braveSha,
          href: "data:application/zip;base64,UEs=",
        },
        {
          browser: "firefox",
          file: "picket-firefox-1.2.0.xpi",
          version: "1.2.0",
          sha256: firefoxSha,
          href: "data:application/x-xpinstall;base64,UEs=",
        },
      ],
    }));
    try {
      const { BrowserIntegration: MockedBrowserIntegration } = await import("./browser");
      const data = session().read();
      render(<MockedBrowserIntegration data={data} />);

      // jsdom defaults to http://localhost, so the HTTP download warning must appear when builds are available.
      expect(screen.getByText("Use HTTPS for downloads")).toBeInTheDocument();
      expect(screen.getByText(/v1\.2\.0 · ZIP/)).toBeInTheDocument();
      expect(screen.getByText(/v1\.2\.0 · Unsigned XPI/)).toBeInTheDocument();

      const braveDownload = screen.getByRole("link", { name: "Download for Brave" });
      const firefoxDownload = screen.getByRole("link", { name: "Download for Firefox" });
      expect(braveDownload).toHaveAttribute("download", "picket-brave-1.2.0.zip");
      expect(firefoxDownload).toHaveAttribute("download", "picket-firefox-1.2.0.xpi");

      expect(screen.getByText(braveSha)).toBeInTheDocument();
      expect(screen.getByText(firefoxSha)).toBeInTheDocument();
      expect(screen.getByText(/brave:\/\/extensions/)).toBeInTheDocument();
      expect(screen.getByText(/Firefox ESR 128\+/)).toBeInTheDocument();
      expect(screen.getByText(/dedicated profile in about:profiles/)).toBeInTheDocument();
      expect(screen.getByText(/xpinstall\.signatures\.required to false/)).toBeInTheDocument();
      expect(screen.getByText(/disables signature checks for every add-on in the profile/)).toBeInTheDocument();
    } finally {
      vi.doUnmock("virtual:review-data");
      vi.resetModules();
    }
  });

  it("renders Backup sample download request status, conditional recovery commands, and refused-archive next steps", () => {
    vi.useFakeTimers();
    try {
      const data = session().read();
      vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:sample");
      const revoke = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
      vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

      render(<Backup data={data} />);
      const systemdCmd = document.querySelector("pre")?.textContent ?? "";
      expect(systemdCmd).toMatch(/sudo systemctl stop picket-core && \\/);
      expect(systemdCmd).toMatch(/picket-core recover .* && \\\nsudo systemctl start picket-core/);
      expect(screen.getByText(/If the archive is refused, leave Core stopped/i)).toBeInTheDocument();

      const docker = screen.getByRole("button", { name: "Docker" });
      expect(docker).toHaveAttribute("aria-pressed", "false");
      fireEvent.click(docker);
      expect(docker).toHaveAttribute("aria-pressed", "true");
      const dockerCmd = document.querySelector("pre")?.textContent ?? "";
      expect(dockerCmd).toMatch(/docker stop picket-core && \\/);
      expect(dockerCmd).toMatch(/recover .* && \\\ndocker start picket-core/);

      fireEvent.click(screen.getByRole("button", { name: "Download sample" }));
      expect(screen.getByRole("status")).toHaveTextContent(/Sample download requested/);
      expect(screen.getByRole("status")).not.toHaveTextContent(/Sample downloaded/);

      vi.advanceTimersByTime(1000);
      expect(revoke).toHaveBeenCalledWith("blob:sample");
    } finally {
      vi.useRealTimers();
    }
  });

  it("labels demo LAN CA example fingerprint, warns against installing fixtures, validates zones, and requires explicit confirmation after rotation", () => {
    const demo = session();
    const data = demo.read();
    const changed = vi.fn();
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:demo-ca");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

    render(<LanCA ctx={{ demo, data, changed, go: noopGo }} />);
    const adminPage = document.querySelector(".admin-page");
    if (adminPage) adminPage.scrollTo = vi.fn();

    expect(screen.getByText(/Example SHA-256 fingerprint \(sample only\)/)).toBeInTheDocument();
    expect(screen.getByText(/Do not install demo downloads/)).toBeInTheDocument();
    expect(screen.getByText(/generates inert sample files, not a usable certificate/)).toBeInTheDocument();

    const zones = screen.getByLabelText<HTMLInputElement>("Permitted zones");
    const initialZones = zones.value;
    expect(initialZones.trim().length).toBeGreaterThan(0);
    const rotate = screen.getByRole("button", { name: "Rotate root" });
    expect(rotate).toBeEnabled();

    // 1. Clearing zones disables rotation and announces an inline alert.
    fireEvent.change(zones, { target: { value: "" } });
    expect(screen.getByRole("alert")).toHaveTextContent(/at least one permitted zone/);
    expect(screen.getByRole("button", { name: "Review changes" })).toBeDisabled();

    // 2. Invalid zone syntax is rejected.
    fireEvent.change(zones, { target: { value: "badzone" } });
    expect(screen.getByRole("alert")).toHaveTextContent(/Enter DNS zones/);

    // 3. Removing the zone covering the console or encrypted DNS hostname is rejected.
    fireEvent.change(zones, { target: { value: "other.arpa" } });
    expect(screen.getByRole("alert")).toHaveTextContent(/Keep a permitted zone for/);

    // 4. Naming the encrypted DNS hostname itself as a zone is rejected.
    const dnsHost = data.settings.settings.edge_dns?.name;
    expect(dnsHost).toBeTruthy();
    fireEvent.change(zones, { target: { value: `${initialZones}, ${dnsHost!}` } });
    expect(screen.getByRole("alert")).toHaveTextContent(/encrypted DNS hostname cannot be a zone itself/);

    // Cancel restores saved zones, clears the alert, and allows two-step rotation.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(zones.value).toBe(initialZones);
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Rotate root" }));
    expect(screen.getByText(/reissue the console and gateway certificates/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Replace root" }));
    expect(changed).toHaveBeenCalledWith("Demo root replaced");
    expect(demo.ca.needsDownload).toBe(true);
    expect(screen.getByText(/Download the replacement root before leaving this page/)).toBeInTheDocument();

    // Clicking Download PEM or CRT only requests the download; reminder stays active if the user cancels.
    fireEvent.click(screen.getByRole("button", { name: "Download PEM" }));
    expect(changed).toHaveBeenLastCalledWith("Sample root download requested");
    expect(demo.ca.needsDownload).toBe(true);
    expect(screen.getByText(/Download the replacement root before leaving this page/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Download CRT" }));
    expect(changed).toHaveBeenLastCalledWith("Sample root download requested");
    expect(demo.ca.needsDownload).toBe(true);

    // Explicit confirmation clears the replacement-root reminder.
    fireEvent.click(screen.getByRole("button", { name: "I have the root file" }));
    expect(demo.ca.needsDownload).toBe(false);
    expect(changed).toHaveBeenLastCalledWith("Replacement root confirmed");
    expect(screen.queryByText(/Download the replacement root before leaving this page/)).not.toBeInTheDocument();
  });

  it("derives administration, gateway, and download hosts consistently from the first permitted zone when Core names are empty and preserves explicit names", () => {
    expect(coreHosts([], ["lab.arpa"])).toEqual(["picket.lab.arpa"]);
    expect(coreHosts(["console.lab.arpa"], ["lab.arpa"])).toEqual(["console.lab.arpa"]);

    const demo = session();
    // Clear web.names so Core derives its default hostname from the first permitted zone.
    demo.saveSettings({ web: { names: [] } }, demo.read().safety);
    const initial = demo.read();
    expect(initial.settings.settings.web?.names ?? []).toEqual([]);
    expect(initial.adminUrl).toBe("https://picket.home.arpa:8443");
    expect(initial.gatewayUrl).toBe("https://picket.home.arpa:7443");
    expect(initial.browserLists(initial.profiles[0]!)?.not_covered_by_dns).toMatch(/^https:\/\/picket\.home\.arpa:8444\//);
    expect(initial.bundles.find((b) => b.id === "block-common")?.archiveUrl).toBe(
      "https://picket.home.arpa:8444/lists/block-common.suricata.tar.gz",
    );

    // Changing the first permitted zone to lab.arpa while Core names remain empty updates all example URLs and Administration validation together.
    demo.ca.zones = ["lab.arpa", "home.arpa"];
    const labData = demo.read();
    expect(labData.adminUrl).toBe("https://picket.lab.arpa:8443");
    expect(labData.gatewayUrl).toBe("https://picket.lab.arpa:7443");
    expect(labData.browserLists(labData.profiles[0]!)?.not_covered_by_dns).toMatch(/^https:\/\/picket\.lab\.arpa:8444\//);
    expect(labData.bundles.find((b) => b.id === "block-common")?.archiveUrl).toBe(
      "https://picket.lab.arpa:8444/lists/block-common.suricata.tar.gz",
    );

    const changed = vi.fn();
    render(<Administration ctx={{ demo, data: labData, changed, go: noopGo }} />);
    expect(screen.getByLabelText("Core hostnames")).toHaveAttribute("placeholder", "picket.lab.arpa");

    // Administration validates encrypted DNS against the derived picket.lab.arpa host.
    const dnsInput = screen.getByLabelText("Encrypted DNS hostname");
    fireEvent.change(dnsInput, { target: { value: "picket.lab.arpa" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(screen.getByRole("alert")).toHaveTextContent(/separate DNS hostname/);

    // Explicit Core hostnames override the zone-derived default across all URLs.
    fireEvent.change(screen.getByLabelText("Core hostnames"), { target: { value: "console.lab.arpa" } });
    fireEvent.change(dnsInput, { target: { value: "dns.lab.arpa" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    const explicit = demo.read();
    expect(explicit.adminUrl).toBe("https://console.lab.arpa:8443");
    expect(explicit.gatewayUrl).toBe("https://console.lab.arpa:7443");
    expect(explicit.browserLists(explicit.profiles[0]!)?.not_covered_by_dns).toMatch(/^https:\/\/console\.lab\.arpa:8444\//);
    expect(explicit.bundles.find((b) => b.id === "block-common")?.archiveUrl).toBe(
      "https://console.lab.arpa:8444/lists/block-common.suricata.tar.gz",
    );
  });

  it("renders SystemStatus summary sections for Core, query log loss, background jobs, and storage", () => {
    const demo = session();
    const data = demo.read();
    render(<SystemStatus demo={demo} data={data} />);
    expect(screen.getAllByText("Picket Core").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByRole("button", { name: "Picket Core" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByText("Background jobs")).toBeInTheDocument();
    expect(screen.getByText("Storage")).toBeInTheDocument();
  });
});

describe("draft guards, TimePicker, and revealSetting accessibility", () => {
  function DraftHarness({ onProceed }: { onProceed: () => void }) {
    const [dirty, setDirty] = useState(true);
    const [finishing, setFinishing] = useState(false);
    const { guard, clear, dialog } = useDiscardPrompt();
    return (
      <>
        <form data-unsaved={dirty || undefined} data-finishing={finishing || undefined}>
          <button type="button" onClick={() => setDirty(false)}>
            Mark clean
          </button>
          <button type="button" onClick={() => setDirty(true)}>
            Mark dirty
          </button>
          <button type="button" onClick={() => setFinishing(true)}>
            Mark finishing
          </button>
        </form>
        <button type="button" onClick={() => guard(onProceed)}>
          Leave
        </button>
        <button type="button" onClick={clear}>
          Clear pending
        </button>
        {dialog}
      </>
    );
  }

  it("prompts before discarding dirty drafts, respects Keep editing, Discard changes, clear, and bypasses clean or finishing forms", () => {
    const onProceed = vi.fn();
    render(<DraftHarness onProceed={onProceed} />);

    expect(hasDraft()).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Leave" }));
    expect(screen.getByText("Discard unsaved changes?")).toBeInTheDocument();
    expect(onProceed).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Keep editing" }));
    expect(screen.queryByText("Discard unsaved changes?")).not.toBeInTheDocument();
    expect(onProceed).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Leave" }));
    expect(screen.getByText("Discard unsaved changes?")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear pending", hidden: true }));
    expect(screen.queryByText("Discard unsaved changes?")).not.toBeInTheDocument();
    expect(onProceed).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Leave" }));
    fireEvent.click(screen.getByRole("button", { name: "Discard changes" }));
    expect(onProceed).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "Mark clean" }));
    expect(hasDraft()).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Leave" }));
    expect(screen.queryByText("Discard unsaved changes?")).not.toBeInTheDocument();
    expect(onProceed).toHaveBeenCalledTimes(2);

    fireEvent.click(screen.getByRole("button", { name: "Mark dirty" }));
    expect(hasDraft()).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Mark finishing" }));
    expect(hasDraft()).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Leave" }));
    expect(onProceed).toHaveBeenCalledTimes(3);
  });

  it("lets TimePicker select presets and validates Custom range 1-minute and 72-hour bounds", () => {
    const toLocalInput = (ms: number) => {
      const d = new Date(ms);
      return new Date(ms - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 19);
    };
    const now = Date.now();
    const apply = vi.fn();
    render(<TimePicker range={preset(24, now)} apply={apply} />);

    fireEvent.click(screen.getByRole("button", { name: "Time range" }));
    fireEvent.click(screen.getByRole("button", { name: "Last hour" }));
    expect(apply).toHaveBeenCalledWith(expect.objectContaining({ hours: 1 }));

    fireEvent.click(screen.getByRole("button", { name: "Time range" }));
    fireEvent.click(screen.getByRole("button", { name: "Custom" }));
    const fromInput = screen.getByLabelText("From");
    const toInput = screen.getByLabelText("To");
    const submitBtn = screen.getByRole("button", { name: "Apply" });
    const hint = screen.getByText(/Choose at least one minute within the last 72 hours/);

    // Sub-minute span (30s) disables Apply and highlights the bound warning.
    fireEvent.change(fromInput, { target: { value: toLocalInput(now - 90_000) } });
    fireEvent.change(toInput, { target: { value: toLocalInput(now - 60_000) } });
    expect(submitBtn).toBeDisabled();
    expect(hint).toHaveClass("amber");

    // Start older than 72 hours disables Apply.
    fireEvent.change(fromInput, { target: { value: toLocalInput(now - 73 * 3600_000) } });
    fireEvent.change(toInput, { target: { value: toLocalInput(now - 60_000) } });
    expect(submitBtn).toBeDisabled();

    // Valid 2-hour window enables Apply and emits the parsed timestamps.
    const validFrom = toLocalInput(now - 2 * 3600_000);
    const validTo = toLocalInput(now - 60_000);
    fireEvent.change(fromInput, { target: { value: validFrom } });
    fireEvent.change(toInput, { target: { value: validTo } });
    expect(submitBtn).toBeEnabled();
    expect(hint).not.toHaveClass("amber");
    fireEvent.click(submitBtn);
    expect(apply).toHaveBeenLastCalledWith({ from: Date.parse(validFrom), to: Date.parse(validTo) });
  });

  it("revealSetting opens collapsed details ancestors, focuses the matching field, and returns false when absent", () => {
    render(
      <div data-testid="root">
        <details data-testid="group">
          <summary>Advanced</summary>
          <label>
            Change limit (%)
            <input aria-label="Change limit (%)" defaultValue="50" />
          </label>
        </details>
      </div>,
    );
    const root = screen.getByTestId("root");
    const details = screen.getByTestId<HTMLDetailsElement>("group");
    const input = screen.getByLabelText("Change limit (%)");
    input.scrollIntoView = vi.fn();
    input.animate = vi.fn();

    expect(details.open).toBe(false);
    expect(revealSetting(root, "Change limit (%)")).toBe(true);
    expect(details.open).toBe(true);
    expect(document.activeElement).toBe(input);
    expect(revealSetting(root, "Nonexistent field")).toBe(false);
    expect(revealSetting(root, "Nonexistent field", "Change limit (%)")).toBe(true);
    expect(document.activeElement).toBe(input);
  });
});

describe("ListSearch IME composition handling", () => {
  function SearchHarness({
    initial = "",
    onCommit,
  }: {
    initial?: string;
    onCommit: (value: string) => void;
  }) {
    const [value, setValue] = useState(initial);
    return (
      <>
        <ListSearch
          label="Search feeds"
          value={value}
          onChange={(e) => {
            setValue(e.target.value);
            onCommit(e.target.value);
          }}
        />
        <button type="button" onClick={() => setValue("")}>
          Reset externally
        </button>
        <button type="button" onClick={() => setValue("manual")}>
          Restore manual
        </button>
      </>
    );
  }

  it("defers onChange during IME composition, commits once on compositionend, and ignores cancelled no-op edits", () => {
    const committed: string[] = [];
    render(<SearchHarness onCommit={(v) => committed.push(v)} />);
    const input = screen.getByLabelText<HTMLInputElement>("Search feeds");

    fireEvent.compositionStart(input);
    fireEvent.input(input, { target: { value: "に" }, isComposing: true });
    expect(input.value).toBe("に");
    expect(committed).toEqual([]);

    fireEvent.input(input, { target: { value: "にほ" }, isComposing: true });
    expect(input.value).toBe("にほ");
    expect(committed).toEqual([]);

    // Commit via compositionend, followed by a Safari/Firefox-style insertFromComposition input.
    fireEvent.compositionEnd(input, { data: "日本", target: { value: "日本" } });
    fireEvent.input(input, { inputType: "insertFromComposition", target: { value: "日本" } });
    expect(input.value).toBe("日本");
    expect(committed).toEqual(["日本"]);

    // Subsequent non-IME typing commits immediately.
    fireEvent.change(input, { target: { value: "日本a" } });
    expect(input.value).toBe("日本a");
    expect(committed).toEqual(["日本", "日本a"]);

    // Cancelling composition back to the existing value does not trigger a redundant onChange.
    fireEvent.compositionStart(input);
    fireEvent.input(input, { target: { value: "日本aに" }, isComposing: true });
    fireEvent.compositionEnd(input, { data: "", target: { value: "日本a" } });
    fireEvent.input(input, { inputType: "insertFromComposition", target: { value: "日本a" } });
    expect(input.value).toBe("日本a");
    expect(committed).toEqual(["日本", "日本a"]);
  });

  it("defers native isComposing inputs without compositionstart and commits once on compositionend or plain change", () => {
    const committed: string[] = [];
    render(<SearchHarness onCommit={(v) => committed.push(v)} />);
    const input = screen.getByLabelText<HTMLInputElement>("Search feeds");

    const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
    expect(setValue).toBeTypeOf("function");
    setValue?.call(input, "に");
    fireEvent(input, new InputEvent("input", { bubbles: true, isComposing: true }));
    expect(input.value).toBe("に");
    expect(committed).toEqual([]);

    fireEvent.compositionEnd(input, { data: "日本", target: { value: "日本" } });
    fireEvent.input(input, { inputType: "insertFromComposition", target: { value: "日本" } });
    expect(committed).toEqual(["日本"]);
    expect(input.value).toBe("日本");

    // Also commits if a subsequent non-composing change arrives with no compositionend.
    setValue?.call(input, "日本に");
    fireEvent(input, new InputEvent("input", { bubbles: true, isComposing: true }));
    expect(input.value).toBe("日本に");
    expect(committed).toEqual(["日本"]);

    fireEvent.change(input, { target: { value: "日本東京" } });
    expect(committed).toEqual(["日本", "日本東京"]);
    expect(input.value).toBe("日本東京");
  });

  it.each(["during", "after"] as const)(
    "discards an IME completion %s Browser Back and accepts a new composition on the restored input",
    (timing) => {
      const committed: string[] = [];
      window.history.replaceState({ picketIndex: 0 }, "", "/feeds?q=manual");
      window.history.pushState({ picketIndex: 1 }, "", "/feeds");

      let abandoned: HTMLInputElement | null = null;
      const finish = () => {
        if (!abandoned) return;
        fireEvent.compositionEnd(abandoned, { data: "日本", target: { value: "日本" } });
        fireEvent.input(abandoned, { inputType: "insertFromComposition", target: { value: "日本" } });
        fireEvent.blur(abandoned);
      };
      // Register BEFORE render so the "during" case runs ahead of ListSearch's popstate listener,
      // exercising the sameHistoryEntry + abandoned-input guards before ListSearch unmounts the input.
      const onEarlyPop = () => {
        window.removeEventListener("popstate", onEarlyPop);
        finish();
      };
      if (timing === "during") {
        window.addEventListener("popstate", onEarlyPop);
      }

      try {
        render(<SearchHarness initial="" onCommit={(v) => committed.push(v)} />);

        abandoned = screen.getByLabelText<HTMLInputElement>("Search feeds");
        fireEvent.compositionStart(abandoned);
        fireEvent.input(abandoned, { target: { value: "に" }, isComposing: true });
        expect(abandoned.value).toBe("に");
        expect(committed).toEqual([]);

        // Simulate Browser Back restoring entry 0 (?q=manual) synchronously before popstate fires.
        window.history.replaceState({ picketIndex: 0 }, "", "/feeds?q=manual");
        fireEvent(window, new PopStateEvent("popstate", { state: { picketIndex: 0 } }));
        fireEvent.click(screen.getByRole("button", { name: "Restore manual" }));
        if (timing === "after") finish();

        const restored = screen.getByLabelText<HTMLInputElement>("Search feeds");
        expect(restored).not.toBe(abandoned);
        expect(restored.value).toBe("manual");
        expect(committed).toEqual([]);

        fireEvent.compositionStart(restored);
        fireEvent.input(restored, { target: { value: "東京" }, isComposing: true });
        expect(committed).toEqual([]);
        fireEvent.compositionEnd(restored, { data: "東京", target: { value: "東京" } });
        expect(restored.value).toBe("東京");
        expect(committed).toEqual(["東京"]);
      } finally {
        window.removeEventListener("popstate", onEarlyPop);
      }
    },
  );

  it("abandons an active IME composition on Back even when the restored route keeps the same search value", () => {
    const committed: string[] = [];
    window.history.replaceState({ picketIndex: 0 }, "", "/feeds?q=manual");
    window.history.pushState({ picketIndex: 1 }, "", "/feeds/manual-block?q=manual");
    render(<SearchHarness initial="manual" onCommit={(v) => committed.push(v)} />);

    const abandoned = screen.getByLabelText<HTMLInputElement>("Search feeds");
    fireEvent.compositionStart(abandoned);
    fireEvent.input(abandoned, { target: { value: "に" }, isComposing: true });
    expect(abandoned.value).toBe("に");

    window.history.replaceState({ picketIndex: 0 }, "", "/feeds?q=manual");
    fireEvent(window, new PopStateEvent("popstate", { state: { picketIndex: 0 } }));
    fireEvent.compositionEnd(abandoned, { data: "日本", target: { value: "日本" } });

    const restored = screen.getByLabelText<HTMLInputElement>("Search feeds");
    expect(restored).not.toBe(abandoned);
    expect(restored.value).toBe("manual");
    expect(committed).toEqual([]);
  });

  it("abandons an active IME composition on external value resets but preserves it across same-entry replaceState", () => {
    const committed: string[] = [];
    window.history.replaceState({ picketIndex: 3 }, "", "/queries?from=1");
    render(<SearchHarness initial="manual" onCommit={(v) => committed.push(v)} />);

    // Same-entry replaceState (such as Follow advancing a relative time window) must not cancel IME.
    let input = screen.getByLabelText<HTMLInputElement>("Search feeds");
    fireEvent.compositionStart(input);
    fireEvent.input(input, { target: { value: "に" }, isComposing: true });
    window.history.replaceState({ picketIndex: 3 }, "", "/queries?from=2");
    fireEvent.compositionEnd(input, { data: "日本", target: { value: "日本" } });
    expect(committed).toEqual(["日本"]);
    expect(input.value).toBe("日本");

    // External reset (such as Clear filter) detaches the composing input and shows the reset value.
    const composing = screen.getByLabelText<HTMLInputElement>("Search feeds");
    fireEvent.compositionStart(composing);
    fireEvent.input(composing, { target: { value: "にほ" }, isComposing: true });
    fireEvent.click(screen.getByRole("button", { name: "Reset externally" }));
    fireEvent.compositionEnd(composing, { data: "東京", target: { value: "東京" } });

    input = screen.getByLabelText<HTMLInputElement>("Search feeds");
    expect(input).not.toBe(composing);
    expect(input.value).toBe("");
    expect(committed).toEqual(["日本"]);
  });
});
