import { EDGE_CABIN, EDGE_HOME } from "../demo/ids";
// Component tests for redesigned console views: Browser integration, Backup, LAN CA,
// System status, TimePicker, draft discard prompts, and revealSetting focus handling.
import { useRef, useState, type ComponentProps } from "react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import type { Chart } from "../src/api/types";
import { PASSWORD_CONTROL_HINT } from "../src/lib/password";
import { buildCoreResources, buildEdgePerformance, chartIntervals } from "../src/features/status/metrics";
import { MembershipChoices } from "./actions";
import { FilterPanel } from "./table";
import { RecordTitle } from "./title";
import { Administration, Diagnostics } from "./administration";
import { BrowserIntegration } from "./browser";
import { ChartBars, interval as formatInterval, type ChartPoint } from "./charts";
import { hasDraft, useDiscardPrompt } from "./drafts";
import { overlayBlocksShortcut } from "./shell";
import { NetworkDetails, type DetailProps } from "./inventory";
import { coreHosts, preset, session, type Data, type Go, type Session, type TimeSpan } from "./model";
import { EdgePerformance } from "./performance";
import { TimePicker } from "./period";
import { ListSearch } from "./primitives";
import { ProviderOverview } from "./providers";
import { Backup, LanCA } from "./recovery";
import { CorePerformance, EdgePerformanceView } from "./resource-charts";
import { revealSetting } from "./setting-search";
import { ProfileLabel, TestResult } from "./shared";
import { SystemStatus } from "./status";
import { QueueDepthHistory } from "./status-parts";

/** Diagnostics with an address around it. */
function DiagnosticsPage(props: Pick<ComponentProps<typeof Diagnostics>, "ctx" | "source" | "search">) {
  const [chosen, choose] = useState<Parameters<ComponentProps<typeof Diagnostics>["choose"]>[0]>({});
  return <Diagnostics {...props} since={chosen.logs} choose={choose} openSource={() => {}} />;
}

const noopGo: Go = Object.assign(() => {}, {
  link: () => ({ href: "#", onClick: () => {} }), list: () => {},
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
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
    expect(screen.getByText("Example Edge API URL")).toBeInTheDocument();
    expect(screen.getByText("Example DoH URL")).toBeInTheDocument();
    expect(screen.queryByText(/paste this address/i)).not.toBeInTheDocument();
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
      expect(screen.getByText(/inert JSON summary sample only/i)).toBeInTheDocument();
      expect(screen.getByText(/unencrypted and carries/i)).toBeInTheDocument();
      expect(screen.getByText("secrets.key")).toBeInTheDocument();
      expect(screen.getByText("age")).toBeInTheDocument();
      expect(screen.getByText(/automatically rolls back to the previous instance/i)).toBeInTheDocument();
      const commands = () => [...document.querySelectorAll("pre")].map((pre) => pre.textContent);
      const [systemdCmd, systemdStart] = commands();
      expect(systemdCmd).toMatch(/sudo systemctl stop picket-core && \\/);
      expect(systemdCmd).toMatch(/picket-core recover .*backup\.tar\.zst$/);
      expect(systemdStart).toBe("sudo systemctl start picket-core");
      expect(screen.getByText(/If the archive is refused, leave Core stopped/i)).toBeInTheDocument();

      const docker = screen.getByRole("button", { name: "Docker" });
      expect(docker).toHaveAttribute("aria-pressed", "false");
      fireEvent.click(docker);
      expect(docker).toHaveAttribute("aria-pressed", "true");
      const [dockerCmd, dockerStart] = commands();
      expect(dockerCmd).toMatch(/^docker stop picket-core\ndocker run /);
      expect(dockerCmd).toMatch(/recover .*backup\.tar\.zst$/);
      expect(dockerStart).toBe("docker start picket-core");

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
    expect(initial.bundles.find((b) => b.id === "block-common")?.rulesUrl).toBe(
      "https://picket.home.arpa:8444/lists/block-common.rules",
    );

    // Changing the first permitted zone to lab.arpa while Core names remain empty updates all example URLs and Administration validation together.
    demo.ca.zones = ["lab.arpa", "home.arpa"];
    const labData = demo.read();
    expect(labData.adminUrl).toBe("https://picket.lab.arpa:8443");
    expect(labData.gatewayUrl).toBe("https://picket.lab.arpa:7443");
    expect(labData.browserLists(labData.profiles[0]!)?.not_covered_by_dns).toMatch(/^https:\/\/picket\.lab\.arpa:8444\//);
    expect(labData.bundles.find((b) => b.id === "block-common")?.rulesUrl).toBe(
      "https://picket.lab.arpa:8444/lists/block-common.rules",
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
    expect(explicit.bundles.find((b) => b.id === "block-common")?.rulesUrl).toBe(
      "https://console.lab.arpa:8444/lists/block-common.rules",
    );
  });

  it("renders SystemStatus summary sections for Core, query log loss, background jobs, and storage", () => {
    const demo = session();
    const data = demo.read();
    render(<SystemStatus demo={demo} data={data} range={preset(24)} onRangeChange={() => {}} />);
    expect(screen.getAllByText("Picket Core").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByRole("button", { name: "Picket Core" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByText("Background jobs")).toBeInTheDocument();
    expect(screen.getByText("Storage")).toBeInTheDocument();
  });

  it("shows only the title of an alert under Background jobs", () => {
    const demo = session("full");
    render(<SystemStatus demo={demo} data={demo.read()} range={preset(24)} onRangeChange={() => {}} />);
    expect(screen.getAllByText("Lookup provider Quad9 credentials failed").length).toBeGreaterThan(0);
    expect(screen.queryByText(/queue issue/i)).not.toBeInTheDocument();
  });
});

describe("names in the demo", () => {
  it("titles a network without a VLAN with its name", () => {
    const demo = session("full");
    const data = demo.read();
    const n = data.networks.find((x) => x.name === "Remote workers VPN")!;
    const setTab = Object.assign(() => {}, { link: () => noopGo.link("networks") });
    render(<NetworkDetails n={n} ctx={{ demo, data, go: noopGo, tab: "Overview", setTab } as unknown as DetailProps} />);
    expect(screen.getByText("Remote workers VPN")).toBeInTheDocument();
    expect(screen.getByText("VLAN", { selector: "dt" }).nextElementSibling).toHaveTextContent(/^—$/);
    expect(screen.queryByText(/null/)).not.toBeInTheDocument();
  });

  it("gives a profile's full name as its title", () => {
    const data = session().read();
    const profile = data.profiles[0]!;
    render(<ProfileLabel data={data} id={profile.id} />);
    expect(screen.getByText(profile.name)).toHaveAttribute("title", profile.name);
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

  it("scopes hasDraft and useDiscardPrompt to a container so an outer dirty form does not block a clean child", () => {
    const onProceed = vi.fn();
    function ScopedHarness() {
      const childRef = useRef<HTMLDivElement>(null);
      const [childDirty, setChildDirty] = useState(false);
      const { guard, dialog } = useDiscardPrompt(childRef);
      return (
        <div>
          <form data-unsaved="">
            <input aria-label="Parent field" />
          </form>
          <div ref={childRef}>
            <form data-unsaved={childDirty || undefined}>
              <button type="button" onClick={() => setChildDirty(true)}>
                Dirty child
              </button>
              <button type="button" onClick={() => guard(onProceed)}>
                Dismiss child
              </button>
            </form>
          </div>
          {dialog}
        </div>
      );
    }

    render(<ScopedHarness />);
    expect(hasDraft()).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Dismiss child" }));
    expect(screen.queryByRole("alertdialog", { name: "Discard unsaved changes?" })).not.toBeInTheDocument();
    expect(onProceed).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "Dirty child" }));
    fireEvent.click(screen.getByRole("button", { name: "Dismiss child" }));
    const prompt = screen.getByRole("alertdialog", { name: "Discard unsaved changes?" });
    expect(overlayBlocksShortcut(document.body)).toBe(true);
    expect(onProceed).toHaveBeenCalledTimes(1);
    fireEvent.click(within(prompt).getByRole("button", { name: "Discard changes" }));
    expect(onProceed).toHaveBeenCalledTimes(2);
    expect(overlayBlocksShortcut(document.body)).toBe(false);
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

function makeChart(stepS: number, fromMs: number, toMs: number, series: Chart["series"]): Chart {
  return {
    step_s: stepS,
    boundaries: [],
    scopes: {},
    stale_after_s: {},
    range: {
      from: new Date(fromMs).toISOString(),
      to: new Date(toMs).toISOString(),
      clipped: false,
      complete: true,
      retained_from: null,
      step_s: stepS,
    },
    series,
  };
}

describe("chart ranges, status windows, and queue labels", () => {
  it("admits complete intervals only up to gateway lastSeen across cache, latency, CPU, and memory", () => {
    const b0 = Date.parse("2026-12-19T08:30:00Z");
    const b1 = Date.parse("2026-12-19T08:45:00Z");
    const b2 = Date.parse("2026-12-19T09:00:00Z");
    const b3 = Date.parse("2026-12-19T09:15:00Z");
    const s0 = b0 / 1000;
    const s1 = b1 / 1000;
    const s2 = b2 / 1000;
    const range: TimeSpan = { from: b0, to: b3 };
    const edgeId = EDGE_CABIN;
    const perfChart = makeChart(900, b0, b3, [
      { name: "cache_hits", labels: {}, edge: edgeId, points: [[s0, 80], [s1, 10], [s2, 95]] },
      { name: "cache_misses", labels: {}, edge: edgeId, points: [[s0, 20], [s1, 90], [s2, 5]] },
      { name: "latency_us.p50", labels: {}, edge: edgeId, points: [[s0, 2_000], [s1, 45_000], [s2, 3_000]] },
      { name: "latency_us.p99", labels: {}, edge: edgeId, points: [[s0, 8_000], [s1, 90_000], [s2, 12_000]] },
      { name: "host_cpu_busy_ratio", labels: {}, edge: edgeId, points: [[s0, 0.25], [s1, 0.6], [s2, 0.2]] },
      { name: "host_cpu_count", labels: {}, edge: edgeId, points: [[s0, 4], [s1, 4], [s2, 4]] },
      { name: "cpu_ms.edge", labels: {}, edge: edgeId, points: [[s0, 180_000], [s1, 900_000], [s2, 180_000]] },
      { name: "cpu_ms.helper", labels: {}, edge: edgeId, points: [[s0, 36_000], [s1, 180_000], [s2, 36_000]] },
      { name: "host_mem_size", labels: {}, edge: edgeId, points: [[s0, 2 * 2 ** 30], [s1, 2 * 2 ** 30], [s2, 2 * 2 ** 30]] },
      { name: "mem_available", labels: {}, edge: edgeId, points: [[s0, 1 * 2 ** 30], [s1, 512 * 2 ** 20], [s2, 1 * 2 ** 30]] },
      { name: "rss", labels: {}, edge: edgeId, points: [[s0, 100 * 2 ** 20], [s1, 300 * 2 ** 20], [s2, 100 * 2 ** 20]] },
      { name: "cgroup_mem.helper_rss", labels: {}, edge: edgeId, points: [[s0, 20 * 2 ** 20], [s1, 60 * 2 ** 20], [s2, 20 * 2 ** 20]] },
    ]);

    const demoStub = {
      performance: () => perfChart,
    } as unknown as Session;
    const sampleEdge = session().read().edges[0];
    if (!sampleEdge) throw new Error("expected demo edge");
    const baseEdge: Data["edges"][number] = {
      ...sampleEdge,
      id: edgeId,
      name: "Cabin",
      online: false,
      lastSeen: Date.parse("2026-12-19T08:48:00Z"),
    };

    const { rerender } = render(<EdgePerformance edge={baseEdge} demo={demoStub} range={range} />);

    // At lastSeen 08:48, only 08:30-08:45 is complete; 08:45-09:00 and 09:00-09:15 are missing gaps.
    expect(screen.getByText("80%")).toBeInTheDocument();
    expect(screen.getByText(/Last reading · 2 ms/)).toBeInTheDocument();
    expect(screen.getByText("25%")).toBeInTheDocument();
    expect(screen.getByText("1,024 MiB")).toBeInTheDocument();
    for (const label of ["Gateway cache hit rate", "Gateway DNS latency · Median", "Router CPU", "Router Memory"]) {
      const slider = screen.getByRole("slider", { name: label });
      expect(slider.querySelectorAll(".bucket")).toHaveLength(3);
      expect(slider.querySelectorAll(".bucket.missing")).toHaveLength(2);
    }

    // At exact end boundary 09:00, 08:45-09:00 is complete while 09:00-09:15 stays a gap.
    rerender(<EdgePerformance edge={{ ...baseEdge, lastSeen: b2 }} demo={demoStub} range={range} />);
    expect(screen.getByText("45%")).toBeInTheDocument();
    expect(screen.getByText(/Last reading · 45 ms/)).toBeInTheDocument();
    expect(screen.getByText("60%")).toBeInTheDocument();
    expect(screen.getByText("1,536 MiB")).toBeInTheDocument();
    for (const label of ["Gateway cache hit rate", "Gateway DNS latency · Median", "Router CPU", "Router Memory"]) {
      const slider = screen.getByRole("slider", { name: label });
      expect(slider.querySelectorAll(".bucket")).toHaveLength(3);
      expect(slider.querySelectorAll(".bucket.missing")).toHaveLength(1);
    }
  });

  it("announces the exact Shift+Arrow zoom range and preserves pointer drags across Follow updates", () => {
    const stepMs = 15 * 60_000;
    const base0 = Date.parse("2026-12-19T08:00:00Z");
    const makePoints = (start: number): ChartPoint[] =>
      Array.from({ length: 6 }, (_, i) => ({
        time: start + i * stepMs,
        end: start + (i + 1) * stepMs,
        total: (i + 1) * 10,
        parts: [["blue-fill", (i + 1) * 10, "Queries"]],
      }));

    const points1 = makePoints(base0);
    const range1: TimeSpan = { from: base0, to: base0 + 6 * stepMs };
    const select = vi.fn();

    const { rerender } = render(
      <ChartBars points={points1} summary="Queries over time" unit="Queries" zoom={{ range: range1, select }} />,
    );
    const slider = screen.getByRole("slider", { name: "Queries over time" });
    fireEvent.focus(slider);
    expect(slider.getAttribute("aria-valuetext")).toContain("Queries 10");
    expect(slider.getAttribute("aria-valuetext")).not.toContain("Selected range");

    // Shift+ArrowRight extends selection from bucket 0 to bucket 2 and announces the exact zoom range.
    fireEvent.keyDown(slider, { key: "ArrowRight", shiftKey: true });
    fireEvent.keyDown(slider, { key: "ArrowRight", shiftKey: true });
    const expectedSpan = { from: points1[0]!.time, to: points1[2]!.end! };
    const expectedLabel = formatInterval({ time: expectedSpan.from, end: expectedSpan.to });
    expect(slider).toHaveAttribute("aria-valuetext", `Selected range ${expectedLabel}, press Enter to zoom`);

    // Pressing Enter zooms that exact announced range.
    fireEvent.keyDown(slider, { key: "Enter" });
    expect(select).toHaveBeenCalledTimes(1);
    expect(select).toHaveBeenLastCalledWith(expectedSpan);

    // Extending and collapsing back to a single point restores the single-point accessible value.
    fireEvent.focus(slider);
    fireEvent.keyDown(slider, { key: "ArrowRight", shiftKey: true });
    expect(slider.getAttribute("aria-valuetext")).toContain("press Enter to zoom");
    fireEvent.keyDown(slider, { key: "ArrowLeft", shiftKey: true });
    expect(slider.getAttribute("aria-valuetext")).toContain("Queries 10");
    expect(slider.getAttribute("aria-valuetext")).not.toContain("Selected range");

    // Selecting the entire range omits "press Enter to zoom" and Enter is a no-op.
    fireEvent.keyDown(slider, { key: "Home" });
    fireEvent.keyDown(slider, { key: "End", shiftKey: true });
    expect(slider.getAttribute("aria-valuetext")).toMatch(/^Selected range /);
    expect(slider.getAttribute("aria-valuetext")).not.toContain("press Enter to zoom");
    fireEvent.keyDown(slider, { key: "Enter" });
    expect(select).toHaveBeenCalledTimes(1);

    // A keyboard Shift+Arrow selection survives Follow ticks, stays clamped inside the current parent
    // window, and zooms the exact announced range on Enter.
    fireEvent.focus(slider);
    fireEvent.keyDown(slider, { key: "ArrowRight", shiftKey: true });
    fireEvent.keyDown(slider, { key: "ArrowRight", shiftKey: true });
    const followShiftMs = 3_000;
    const pointsFollow = makePoints(base0 + followShiftMs);
    const rangeFollow: TimeSpan = { from: base0 + followShiftMs, to: base0 + 6 * stepMs + followShiftMs };
    rerender(<ChartBars points={pointsFollow} summary="Queries over time" unit="Queries" zoom={{ range: rangeFollow, select }} />);
    const clampedSpan = { from: rangeFollow.from, to: points1[2]!.end! };
    const clampedLabel = formatInterval({ time: clampedSpan.from, end: clampedSpan.to });
    expect(slider).toHaveAttribute("aria-valuetext", `Selected range ${clampedLabel}, press Enter to zoom`);
    fireEvent.keyDown(slider, { key: "Enter" });
    expect(select).toHaveBeenCalledTimes(2);
    expect(select).toHaveBeenLastCalledWith(clampedSpan);

    // Pointer drag during Follow snapshots the pointer-down points and range.
    const base1 = base0 + stepMs;
    const points2 = makePoints(base1);
    const range2: TimeSpan = { from: base1, to: base1 + 6 * stepMs };
    vi.spyOn(slider, "getBoundingClientRect").mockReturnValue({
      x: 0,
      y: 0,
      left: 0,
      top: 0,
      right: 600,
      bottom: 100,
      width: 600,
      height: 100,
      toJSON: () => ({}),
    });
    rerender(<ChartBars points={points1} summary="Queries over time" unit="Queries" zoom={{ range: range1, select }} />);
    fireEvent.pointerDown(slider, { button: 0, isPrimary: true, pointerId: 1, pointerType: "mouse", clientX: 150 });
    // Follow advances the chart mid-drag.
    rerender(<ChartBars points={points2} summary="Queries over time" unit="Queries" zoom={{ range: range2, select }} />);
    fireEvent.pointerMove(slider, { isPrimary: true, pointerId: 1, pointerType: "mouse", clientX: 350 });
    fireEvent.pointerUp(slider, { isPrimary: true, pointerId: 1, pointerType: "mouse", clientX: 350 });
    expect(select).toHaveBeenCalledTimes(3);
    expect(select).toHaveBeenLastCalledWith({ from: points1[1]!.time, to: points1[3]!.end! });

    // Losing pointer capture mid-drag releases the snapshot so live updates resume cleanly.
    rerender(<ChartBars points={points1} summary="Queries over time" unit="Queries" zoom={{ range: range1, select }} />);
    fireEvent.pointerDown(slider, { button: 0, isPrimary: true, pointerId: 1, pointerType: "mouse", clientX: 150 });
    rerender(<ChartBars points={points2} summary="Queries over time" unit="Queries" zoom={{ range: range2, select }} />);
    expect(slider.getAttribute("aria-valuetext")).toContain(formatInterval(points1[1]!));
    fireEvent.lostPointerCapture(slider, { pointerId: 1 });
    expect(slider.getAttribute("aria-valuetext")).toContain(formatInterval(points2[1]!));
    fireEvent.pointerUp(slider, { isPrimary: true, pointerId: 1, pointerType: "mouse", clientX: 350 });
    expect(select).toHaveBeenCalledTimes(3);
  });

  it("preserves zero hits and zero misses explanation and distinguishes it from missing cache samples", () => {
    const b0 = Date.parse("2026-12-19T08:00:00Z");
    const b1 = Date.parse("2026-12-19T08:15:00Z");
    const b2 = Date.parse("2026-12-19T08:30:00Z");
    const b3 = Date.parse("2026-12-19T08:45:00Z");
    const range: TimeSpan = { from: b0, to: b3 };
    const edgeId = EDGE_HOME;
    const chart = makeChart(900, b0, b3, [
      { name: "cache_hits", labels: {}, edge: edgeId, points: [[b0 / 1000, 75], [b1 / 1000, 0], [b2 / 1000, null]] },
      { name: "cache_misses", labels: {}, edge: edgeId, points: [[b0 / 1000, 25], [b1 / 1000, 0], [b2 / 1000, null]] },
    ]);
    const intervals = chartIntervals(chart, range, { completedOnly: true, now: b3 });
    const perf = buildEdgePerformance(chart, edgeId, intervals);

    const { rerender } = render(
      <EdgePerformanceView perf={perf} stepS={900} range={range} online hasReported tail={false} onTailChange={() => {}} />,
    );
    const slider = screen.getByRole("slider", { name: "Gateway cache hit rate" });
    const buckets = slider.querySelectorAll(".bucket");
    expect(buckets).toHaveLength(3);
    expect(buckets[0]).not.toHaveClass("missing");
    expect(buckets[1]).not.toHaveClass("missing");
    expect(buckets[2]).toHaveClass("missing");

    // Bucket 1 (0 hits, 0 misses) explains zero lookups rather than missing data.
    fireEvent.focus(slider);
    fireEvent.keyDown(slider, { key: "ArrowRight" });
    expect(slider.getAttribute("aria-valuetext")).toContain("No cache lookups · 0 hits · 0 misses");
    expect(slider.getAttribute("aria-valuetext")).not.toContain("Data unavailable");
    const tip = slider.querySelector(".chart-tip");
    expect(tip).toHaveTextContent("No cache lookups · 0 hits · 0 misses");
    expect(tip).not.toHaveTextContent("Data unavailable");

    // Bucket 2 (missing sample) reports Data unavailable.
    fireEvent.keyDown(slider, { key: "ArrowRight" });
    expect(slider.getAttribute("aria-valuetext")).toContain("Data unavailable");
    expect(slider.querySelector(".chart-tip")).toHaveTextContent("Data unavailable");

    // All-zero-lookup range shows "No cache lookups" empty overlay vs 0% hits showing "No cache hits".
    fireEvent.blur(slider);
    const zeroLookupsChart = makeChart(900, b0, b2, [
      { name: "cache_hits", labels: {}, edge: edgeId, points: [[b0 / 1000, 0], [b1 / 1000, 0]] },
      { name: "cache_misses", labels: {}, edge: edgeId, points: [[b0 / 1000, 0], [b1 / 1000, 0]] },
    ]);
    const zeroIntervals = chartIntervals(zeroLookupsChart, { from: b0, to: b2 }, { completedOnly: true, now: b2 });
    rerender(
      <EdgePerformanceView
        perf={buildEdgePerformance(zeroLookupsChart, edgeId, zeroIntervals)}
        stepS={900}
        range={{ from: b0, to: b2 }}
        online
        hasReported
        tail={false}
        onTailChange={() => {}}
      />,
    );
    expect(screen.getByText("No cache lookups")).toBeInTheDocument();

    const zeroHitsChart = makeChart(900, b0, b2, [
      { name: "cache_hits", labels: {}, edge: edgeId, points: [[b0 / 1000, 0], [b1 / 1000, 0]] },
      { name: "cache_misses", labels: {}, edge: edgeId, points: [[b0 / 1000, 10], [b1 / 1000, 5]] },
    ]);
    rerender(
      <EdgePerformanceView
        perf={buildEdgePerformance(zeroHitsChart, edgeId, zeroIntervals)}
        stepS={900}
        range={{ from: b0, to: b2 }}
        online
        hasReported
        tail={false}
        onTailChange={() => {}}
      />,
    );
    expect(screen.getByText("No cache hits")).toBeInTheDocument();
  });

  it("uses consistent active-job labels across Background jobs summary, chart, tooltip, filters, and empty state", () => {
    const demo = session();
    const data = demo.read();
    const b0 = Date.parse("2026-12-19T08:00:00Z");
    const b1 = Date.parse("2026-12-19T08:15:00Z");
    const b2 = Date.parse("2026-12-19T08:30:00Z");
    const range: TimeSpan = { from: b0, to: b2 };

    // SystemStatus summary uses active jobs (waiting + running) across both lanes.
    render(<SystemStatus demo={demo} data={data} range={preset(24)} onRangeChange={() => {}} />);
    const bgSummary = screen.getByText("Background jobs").closest("summary");
    expect(bgSummary).not.toBeNull();
    expect(within(bgSummary as HTMLElement).getByText(/3 active/)).toBeInTheDocument();
    expect(bgSummary).not.toHaveTextContent(/waiting/i);
    cleanup();

    // A range before the kept history has no counts, which isn't the same as no jobs.
    const old: TimeSpan = { from: Date.parse("2026-01-01T00:00:00Z"), to: Date.parse("2026-01-01T01:00:00Z") };
    render(<SystemStatus demo={demo} data={data} range={old} onRangeChange={() => {}} />);
    expect(screen.getByText("Background jobs").closest("summary")).toHaveTextContent("Unavailable");
    expect(screen.queryByText("Light lane waiting")).not.toBeInTheDocument();
    cleanup();

    // QueueDepthHistory heading, filters, tooltip, and single-lane isolation match active jobs.
    const queueChart = makeChart(900, b0, b2, [
      { name: "queue_depth", labels: { queue: "light" }, edge: null, points: [[b0 / 1000, 4], [b1 / 1000, 1]] },
      { name: "queue_depth", labels: { queue: "heavy" }, edge: null, points: [[b0 / 1000, 2], [b1 / 1000, 3]] },
    ]);
    const intervals = chartIntervals(queueChart, range, { completedOnly: true, now: b2 });
    const { rerender } = render(<QueueDepthHistory chart={queueChart} intervals={intervals} range={range} />);
    expect(screen.getByText("Highest sampled · 6 active")).toBeInTheDocument();

    const lightBtn = screen.getByRole("button", { name: "Light lane" });
    const heavyBtn = screen.getByRole("button", { name: "Heavy lane" });
    const slider = screen.getByRole("slider", { name: /Core active jobs/ });
    fireEvent.focus(slider);
    expect(slider.getAttribute("aria-valuetext")).toContain("Active jobs 6, Light lane 4, Heavy lane 2");
    expect(slider.querySelector(".chart-tip")).toHaveTextContent("Active jobs6Light lane4Heavy lane2");

    fireEvent.click(heavyBtn);
    expect(screen.getByText("Highest sampled · 3 active")).toBeInTheDocument();
    fireEvent.click(heavyBtn);
    fireEvent.click(lightBtn);
    expect(screen.getByText("Highest sampled · 4 active")).toBeInTheDocument();

    // Empty state uses "No active jobs".
    const zeroChart = makeChart(900, b0, b2, [
      { name: "queue_depth", labels: { queue: "light" }, edge: null, points: [[b0 / 1000, 0], [b1 / 1000, 0]] },
      { name: "queue_depth", labels: { queue: "heavy" }, edge: null, points: [[b0 / 1000, 0], [b1 / 1000, 0]] },
    ]);
    rerender(<QueueDepthHistory chart={zeroChart} intervals={intervals} range={range} />);
    fireEvent.blur(screen.getByRole("slider", { name: /Core active jobs/ }));
    expect(screen.getByText("No active jobs")).toBeInTheDocument();
  });

  it("names the offline gateway whose readings are missing from query log delivery", () => {
    const demo = session();
    render(<SystemStatus demo={demo} data={demo.read()} range={preset(24)} onRangeChange={() => {}} />);
    expect(screen.getByText("Query log delivery").closest("summary")).toHaveTextContent("Stale data");
    expect(screen.getByText("Missing heartbeat readings from: Cabin.")).toBeInTheDocument();
    cleanup();

    // Once it is deleted, the others' readings are complete.
    demo.removeEdge(EDGE_CABIN);
    render(<SystemStatus demo={demo} data={demo.read()} range={preset(24)} onRangeChange={() => {}} />);
    expect(screen.getByText("Query log delivery").closest("summary")).toHaveTextContent("No losses in 24h");
  });

  it("refreshes relative SystemStatus windows across a 15-minute boundary without false stale warnings and preserves real gaps", () => {
    vi.useFakeTimers();
    const beforeBoundary = Date.parse("2026-12-19T08:59:50Z");
    const afterBoundary = Date.parse("2026-12-19T09:00:00Z");
    vi.setSystemTime(beforeBoundary);

    const demo = session();
    // Cabin is offline, which is a gap of its own.
    demo.removeEdge(EDGE_CABIN);
    const data = demo.read();
    const observedRanges: (TimeSpan | undefined)[] = [];
    const baseSystemStatus = demo.systemStatus.bind(demo);
    vi.spyOn(demo, "systemStatus").mockImplementation((r) => {
      observedRanges.push(r);
      return baseSystemStatus(r);
    });

    function StatusHarness({ initial }: Readonly<{ initial: TimeSpan }>) {
      const [range, setRange] = useState<TimeSpan>(initial);
      return <SystemStatus demo={demo} data={data} range={range} onRangeChange={setRange} />;
    }

    const { rerender } = render(<StatusHarness initial={preset(24, beforeBoundary)} />);
    expect(observedRanges.at(-1)?.to).toBe(beforeBoundary);
    const deliverySummary = () => screen.getByText("Query log delivery").closest("summary") as HTMLElement;
    expect(deliverySummary()).toHaveTextContent(/in 24h/);
    expect(deliverySummary()).not.toHaveTextContent("Stale data");
    const cpuSlider = () => screen.getByRole("slider", { name: "Host CPU" });
    const lastBucketEnd = () => {
      const s = cpuSlider();
      fireEvent.focus(s);
      fireEvent.keyDown(s, { key: "End" });
      return s.getAttribute("aria-valuetext") ?? "";
    };
    expect(lastBucketEnd()).toContain("08:50 – 08:55");

    // Crossing 09:00:00Z refreshes the relative Last 24 hours window and admits the newly completed interval.
    act(() => {
      vi.advanceTimersByTime(10_000);
    });
    expect(observedRanges.at(-1)?.to).toBe(afterBoundary);
    expect(lastBucketEnd()).toContain("08:55 – 09:00");
    expect(deliverySummary()).toHaveTextContent(/in 24h/);
    expect(deliverySummary()).not.toHaveTextContent("Stale data");

    // A custom range (no `hours`) stays stationary across a step boundary.
    const customRange: TimeSpan = { from: beforeBoundary - 2 * 3600_000, to: beforeBoundary };
    const countBeforeCustom = observedRanges.length;
    rerender(<SystemStatus demo={demo} data={data} range={customRange} onRangeChange={() => {}} />);
    expect(observedRanges).toHaveLength(countBeforeCustom + 1);
    act(() => {
      vi.advanceTimersByTime(15 * 60_000);
    });
    expect(observedRanges).toHaveLength(countBeforeCustom + 1);

    // A genuine delivery gap before the request cutoff still surfaces "Stale data".
    const b0 = Date.parse("2026-12-19T08:30:00Z");
    const b1 = Date.parse("2026-12-19T08:45:00Z");
    const b2 = Date.parse("2026-12-19T09:00:00Z");
    const gapRange: TimeSpan = { from: b0, to: b2 };
    const baseStatus = baseSystemStatus(gapRange);
    vi.spyOn(demo, "systemStatus").mockReturnValue({
      ...baseStatus,
      chart: makeChart(900, b0, b2, [
        { name: "core_rss", labels: {}, edge: null, points: [[b0 / 1000, 1], [b1 / 1000, null]] },
        ...data.edges.map((e) => ({ name: "queries", labels: {}, edge: e.id, points: [[b0 / 1000, 1], [b1 / 1000, 1]] as [number, number][] })),
      ]),
    });
    rerender(<SystemStatus demo={demo} data={data} range={gapRange} onRangeChange={() => {}} />);
    expect(deliverySummary()).toHaveTextContent("Stale data");
  });

  it("keeps disabled provider Check now reachable by keyboard and touch without starting a check", () => {
    const demo = session();
    const data = demo.read();
    const baseItem = data.providers[0]!;
    const disabledItem = { ...baseItem, values: { ...baseItem.values, enabled: "No" } };
    const changed = vi.fn();
    const checkSpy = vi.spyOn(demo, "checkProvider");
    const ctx: DetailProps = {
      demo,
      data,
      range: preset(24),
      go: noopGo,
      changed,
      nameDraft: [disabledItem.name, () => {}],
      openTrial: () => {},
      createDependency: () => {},
      duplicate: () => ({ href: "#", onClick: () => {} }),
      healthSource: ["", () => {}],
      tab: "Overview",
      setTab: Object.assign(() => {}, { link: () => ({ href: "#", onClick: () => {} }), list: () => {} }),
      overridesOnly: false,
      toggleOverrides: () => {},
    };

    const { rerender } = render(<ProviderOverview item={disabledItem} ctx={ctx} />);
    const checkBtn = screen.getByRole("button", { name: "Check now" });
    expect(checkBtn).not.toBeDisabled();
    expect(checkBtn).toHaveAttribute("aria-disabled", "true");
    expect(checkBtn).not.toHaveAttribute("aria-describedby");

    act(() => checkBtn.focus());
    const tip = screen.getByRole("tooltip");
    expect(tip).toHaveTextContent("Enable this provider in Settings to check it.");
    expect(checkBtn).toHaveAttribute("aria-describedby", tip.id);

    fireEvent.keyDown(checkBtn, { key: "Escape" });
    expect(screen.queryByRole("tooltip")).toBeNull();
    expect(checkBtn).not.toHaveAttribute("aria-describedby");

    // Clicking or activating via touch/Enter toggles the explanation and never triggers a provider check.
    fireEvent.click(checkBtn);
    expect(screen.getByRole("tooltip")).toHaveTextContent("Enable this provider in Settings to check it.");
    fireEvent.click(checkBtn);
    expect(screen.queryByRole("tooltip")).toBeNull();
    expect(checkSpy).not.toHaveBeenCalled();
    expect(changed).not.toHaveBeenCalled();

    // Enabled providers still start a check when clicked.
    rerender(<ProviderOverview item={baseItem} ctx={ctx} />);
    const enabledBtn = screen.getByRole("button", { name: "Check now" });
    expect(enabledBtn).not.toHaveAttribute("aria-disabled", "true");
    fireEvent.click(enabledBtn);
    expect(checkSpy).toHaveBeenCalledWith(baseItem.id);
    expect(changed).toHaveBeenCalledWith("Provider check started");
  });

  it("exposes full timestamps in Last test to keyboard and touch users without tabIndex -1", () => {
    render(
      <TestResult target="isitblocked.org" at="2026-12-19T14:30:00Z" passed>
        <p>The sample was blocked as expected.</p>
      </TestResult>,
    );

    const trigger = document.querySelector<HTMLButtonElement>(".time-trigger");
    expect(trigger).not.toBeNull();
    expect(trigger!.tabIndex).toBe(0);
    expect(trigger!.querySelector("time")).toHaveAttribute("datetime", "2026-12-19T14:30:00.000Z");

    act(() => trigger!.focus());
    const tip = screen.getByRole("tooltip");
    expect(tip).toHaveTextContent(/19 Dec 2026 .*UTC/);
    expect(trigger).toHaveAttribute("aria-describedby", tip.id);

    fireEvent.keyDown(trigger!, { key: "Escape" });
    expect(screen.queryByRole("tooltip")).toBeNull();

    // Touch / pointer activation toggles the visual tooltip open and closed.
    fireEvent.click(trigger!);
    expect(screen.getByRole("tooltip")).toHaveTextContent(/19 Dec 2026 .*UTC/);
    fireEvent.click(trigger!);
    expect(screen.queryByRole("tooltip")).toBeNull();
  });

  it("exposes scoped column headers for Diagnostics time, severity, and message", () => {
    const demo = session();
    const data = demo.read();
    render(<DiagnosticsPage ctx={{ demo, data, changed: () => {}, go: noopGo }} search="" />);

    const table = screen.getByRole("table", { name: "Diagnostic logs" });
    const headers = within(table).getAllByRole("columnheader");
    expect(headers.map((h) => h.textContent)).toEqual(["Date and time", "Severity", "Message"]);
    for (const header of headers) {
      expect(header).toHaveAttribute("scope", "col");
    }
  });

  it("shows all of the plugins' memory alone, and what fits under the host's reading beside Core", () => {
    const mib = 1024 * 1024;
    const from = Date.parse("2026-12-19T08:00:00Z");
    const range: TimeSpan = { from, to: from + 900_000 };
    const line = (name: string, value: number) => ({ name, labels: {}, edge: null, points: [[from / 1000, value * mib] as [number, number]] });
    const chart = makeChart(900, range.from, range.to, [line("core_host_mem_size", 100), line("core_host_mem_available", 60), line("core_rss", 30), line("plugin_mem", 25)]);
    render(<CorePerformance summary={buildCoreResources(chart, chartIntervals(chart, range, { completedOnly: true, now: range.to }))} range={range} />);
    const memory = (of: string) => screen.getByRole("slider", { name: `${of} Memory` }).closest(".edge-metric");
    expect(memory("Host")).toHaveTextContent("40 MiB");
    fireEvent.click(screen.getByRole("button", { name: "Plugins" }));
    expect(memory("Plugins")).toHaveTextContent("25 MiB");
    fireEvent.click(screen.getByRole("button", { name: "Picket Core" }));
    expect(screen.getByRole("slider", { name: /Core.* Memory$/ }).closest(".edge-metric")).toHaveTextContent("40 MiB");
  });

  it("renders amber and blue chart thresholds in CorePerformance and EdgePerformanceView and exposes them on keyboard focus", () => {
    const mib = 1024 * 1024;
    const gib = 1024 * 1024 * 1024;
    const b0 = Date.parse("2026-12-19T08:00:00Z");
    const b1 = Date.parse("2026-12-19T08:15:00Z");
    const b2 = Date.parse("2026-12-19T08:30:00Z");
    const range: TimeSpan = { from: b0, to: b2 };

    const coreChart = makeChart(900, b0, b2, [
      { name: "core_host_cpu_busy_ratio", labels: {}, edge: null, points: [[b0 / 1000, 0.25], [b1 / 1000, 0.3]] },
      { name: "core_host_cpu_count", labels: {}, edge: null, points: [[b0 / 1000, 4], [b1 / 1000, 4]] },
      { name: "core_cpu_ms", labels: {}, edge: null, points: [[b0 / 1000, 180_000], [b1 / 1000, 216_000]] },
      { name: "core_host_mem_size", labels: {}, edge: null, points: [[b0 / 1000, 8192 * mib], [b1 / 1000, 8192 * mib]] },
      { name: "core_host_mem_available", labels: {}, edge: null, points: [[b0 / 1000, 6192 * mib], [b1 / 1000, 6092 * mib]] },
      { name: "core_rss", labels: {}, edge: null, points: [[b0 / 1000, 512 * mib], [b1 / 1000, 600 * mib]] },
      { name: "core_cgroup_mem_limit", labels: {}, edge: null, points: [[b0 / 1000, 1024 * mib], [b1 / 1000, 1024 * mib]] },
      { name: "core_disk_size", labels: {}, edge: null, points: [[b0 / 1000, 100 * gib], [b1 / 1000, 100 * gib]] },
      { name: "core_disk_free", labels: {}, edge: null, points: [[b0 / 1000, 50 * gib], [b1 / 1000, 45 * gib]] },
      { name: "core_disk_used", labels: {}, edge: null, points: [[b0 / 1000, 12 * gib], [b1 / 1000, 14 * gib]] },
    ]);
    const coreIntervals = chartIntervals(coreChart, range, { completedOnly: true, now: b2 });
    const coreSummary = buildCoreResources(coreChart, coreIntervals);

    render(
      <CorePerformance
        summary={coreSummary}
        diskAlert={{
          kind: "low_disk",
          freeThresholdBytes: 10 * gib,
          usedThresholdBytes: 90 * gib,
          source: "default",
          delay: null,
          openAlert: undefined,
        }}
        range={range}
      />,
    );

    // Default view shows amber low-disk threshold on Host Disk used and omits blue memory limit on Host Memory.
    const diskSlider = screen.getByRole("slider", { name: "Host Disk used" });
    const amberThreshold = diskSlider.querySelector<HTMLElement>(".chart-threshold.amber");
    expect(amberThreshold).not.toBeNull();
    expect(amberThreshold).toHaveAttribute("title", "Low-disk alert threshold (10.0 GiB free)");
    expect(amberThreshold?.getAttribute("style")).toMatch(/min\((?:calc\()?100% - 1\.5px\)?, 100%\)/);
    expect(diskSlider).toHaveAccessibleDescription("Low-disk alert threshold (10.0 GiB free)");

    const hostMemSlider = screen.getByRole("slider", { name: "Host Memory" });
    expect(hostMemSlider.querySelector(".chart-threshold.blue")).toBeNull();
    expect(hostMemSlider).not.toHaveAttribute("aria-describedby");
    fireEvent.focus(hostMemSlider);
    expect(hostMemSlider.querySelector(".chart-tip")).toHaveTextContent("Host available 6,192 of 8,192 MiB");

    // Isolating "Picket Core" via the native filter button switches to the blue container memory limit.
    const coreFilterBtn = screen.getByRole("button", { name: "Picket Core" });
    expect(coreFilterBtn.tagName).toBe("BUTTON");
    expect(coreFilterBtn).toHaveAttribute("type", "button");
    act(() => coreFilterBtn.focus());
    expect(document.activeElement).toBe(coreFilterBtn);
    fireEvent.click(coreFilterBtn);

    const coreMemSlider = screen.getByRole("slider", { name: "Picket Core Memory" });
    fireEvent.focus(coreMemSlider);
    expect(coreMemSlider.querySelector(".chart-tip")).toHaveTextContent("Host available 6,192 of 8,192 MiB");
    const blueThreshold = coreMemSlider.querySelector<HTMLElement>(".chart-threshold.blue");
    expect(blueThreshold).not.toBeNull();
    expect(blueThreshold).toHaveAttribute("title", "Container memory limit (1.0 GiB)");
    expect(coreMemSlider).toHaveAccessibleDescription("Container memory limit (1.0 GiB)");
    expect(screen.getByRole("slider", { name: "Picket Core Disk used" }).querySelector(".chart-threshold")).toBeNull();
    expect(screen.getByRole("slider", { name: "Picket Core Disk used" })).not.toHaveAttribute("aria-describedby");

    cleanup();

    // EdgePerformanceView renders the blue container memory limit when isolating "Picket Edge".
    const edgeId = EDGE_HOME;
    const edgeChart = makeChart(900, b0, b2, [
      { name: "host_cpu_busy_ratio", labels: {}, edge: edgeId, points: [[b0 / 1000, 0.2], [b1 / 1000, 0.25]] },
      { name: "host_cpu_count", labels: {}, edge: edgeId, points: [[b0 / 1000, 2], [b1 / 1000, 2]] },
      { name: "cpu_ms.edge", labels: {}, edge: edgeId, points: [[b0 / 1000, 90_000], [b1 / 1000, 108_000]] },
      { name: "cpu_ms.helper", labels: {}, edge: edgeId, points: [[b0 / 1000, 18_000], [b1 / 1000, 18_000]] },
      { name: "host_mem_size", labels: {}, edge: edgeId, points: [[b0 / 1000, 2048 * mib], [b1 / 1000, 4096 * mib]] },
      { name: "mem_available", labels: {}, edge: edgeId, points: [[b0 / 1000, 1048 * mib], [b1 / 1000, 1000 * mib]] },
      { name: "rss", labels: {}, edge: edgeId, points: [[b0 / 1000, 256 * mib], [b1 / 1000, 300 * mib]] },
      { name: "cgroup_mem.helper_rss", labels: {}, edge: edgeId, points: [[b0 / 1000, 32 * mib], [b1 / 1000, 32 * mib]] },
      { name: "cgroup_mem_limit", labels: {}, edge: edgeId, points: [[b0 / 1000, 512 * mib], [b1 / 1000, 512 * mib]] },
    ]);
    const edgePerf = buildEdgePerformance(edgeChart, edgeId, chartIntervals(edgeChart, range, { completedOnly: true, now: b2 }));

    render(
      <EdgePerformanceView
        perf={edgePerf}
        stepS={900}
        range={range}
        online
        hasReported
        tail={false}
        onTailChange={() => {}}
      />,
    );

    const routerMemory = screen.getByRole("slider", { name: "Router Memory" });
    expect(routerMemory.querySelector(".chart-threshold.blue")).toBeNull();
    fireEvent.focus(routerMemory);
    expect(routerMemory.querySelector(".chart-tip")).toHaveTextContent("Router available 1,048 of 2,048 MiB");
    fireEvent.keyDown(routerMemory, { key: "ArrowRight" });
    expect(routerMemory).toHaveAttribute("aria-valuetext", expect.stringContaining("Router available 1,000 of 4,096 MiB"));
    fireEvent.click(screen.getByRole("button", { name: "Picket Edge" }));
    const edgeMemSlider = screen.getByRole("slider", { name: "Picket Edge Memory" });
    const edgeBlueThreshold = edgeMemSlider.querySelector<HTMLElement>(".chart-threshold.blue");
    expect(edgeBlueThreshold).not.toBeNull();
    expect(edgeBlueThreshold).toHaveAttribute("title", "Container memory limit (512 MiB)");
    expect(edgeMemSlider).toHaveAccessibleDescription("Container memory limit (512 MiB)");
  });

  it("supports keyboard navigation on ChartBars across focus, arrows, Home, End, Escape, and active threshold description", () => {
    const b0 = Date.parse("2026-12-19T08:00:00Z");
    const stepMs = 15 * 60_000;
    const points: ChartPoint[] = [10, 25, 40, 60].map((val, i) => ({
      time: b0 + i * stepMs,
      end: b0 + (i + 1) * stepMs,
      total: val,
      parts: [["mint", val, "Used"]],
    }));

    render(
      <ChartBars
        summary="Host Disk used"
        unit="Disk used (GiB)"
        points={points}
        threshold={{ value: 80, label: "Low-disk alert threshold (20 GiB free)", tone: "amber" }}
      />,
    );

    const slider = screen.getByRole("slider", { name: "Host Disk used" });
    expect(slider).toHaveAccessibleDescription("Low-disk alert threshold (20 GiB free)");
    expect(slider.querySelector(".chart-threshold.amber")).not.toBeNull();
    expect(slider.querySelector(".bucket.marked")).toBeNull();
    expect(slider.querySelector(".chart-tip")).toBeNull();

    const buckets = () => Array.from(slider.querySelectorAll(".bucket"));

    fireEvent.focus(slider);
    expect(slider).toHaveAttribute("aria-valuenow", "1");
    expect(slider.getAttribute("aria-valuetext")).toContain("Disk used (GiB) 10");
    expect(buckets()[0]).toHaveClass("marked");
    expect(slider.querySelector(".chart-tip")).toHaveTextContent("Disk used (GiB)10");

    fireEvent.keyDown(slider, { key: "ArrowRight" });
    expect(slider).toHaveAttribute("aria-valuenow", "2");
    expect(slider.getAttribute("aria-valuetext")).toContain("Disk used (GiB) 25");
    expect(buckets()[1]).toHaveClass("marked");
    expect(slider.querySelector(".chart-tip")).toHaveTextContent("Disk used (GiB)25");

    fireEvent.keyDown(slider, { key: "End" });
    expect(slider).toHaveAttribute("aria-valuenow", "4");
    expect(slider.getAttribute("aria-valuetext")).toContain("Disk used (GiB) 60");
    expect(buckets()[3]).toHaveClass("marked");
    expect(slider.querySelector(".chart-tip")).toHaveTextContent("Disk used (GiB)60");

    fireEvent.keyDown(slider, { key: "ArrowLeft" });
    expect(slider).toHaveAttribute("aria-valuenow", "3");
    expect(slider.getAttribute("aria-valuetext")).toContain("Disk used (GiB) 40");
    expect(buckets()[2]).toHaveClass("marked");
    expect(slider.querySelector(".chart-tip")).toHaveTextContent("Disk used (GiB)40");

    fireEvent.keyDown(slider, { key: "Home" });
    expect(slider).toHaveAttribute("aria-valuenow", "1");
    expect(slider.getAttribute("aria-valuetext")).toContain("Disk used (GiB) 10");
    expect(buckets()[0]).toHaveClass("marked");

    fireEvent.keyDown(slider, { key: "Escape" });
    expect(slider.querySelector(".bucket.marked")).toBeNull();
    expect(slider.querySelector(".chart-tip")).toBeNull();
  });

  it("keeps Picket Edge CPU and memory visible across disabled, recovering, zero-reading, and missing-router-total helper scenarios", () => {
    const mib = 1024 * 1024;
    const edgeId = EDGE_HOME;
    const stepS = 60;
    const t0 = Date.parse("2026-12-19T08:00:00Z");
    const ts = (i: number) => t0 / 1000 + i * stepS;

    // 1. Disabled / absent firewall helper across the entire range.
    const disabledRange: TimeSpan = { from: t0, to: t0 + 2 * stepS * 1000 };
    const disabledChart = makeChart(stepS, disabledRange.from, disabledRange.to, [
      { name: "host_cpu_busy_ratio", labels: {}, edge: edgeId, points: [[ts(0), 0.2], [ts(1), 0.25]] },
      { name: "host_cpu_count", labels: {}, edge: edgeId, points: [[ts(0), 2], [ts(1), 2]] },
      { name: "cpu_ms.edge", labels: {}, edge: edgeId, points: [[ts(0), 6_000], [ts(1), 9_600]] },
      { name: "host_mem_size", labels: {}, edge: edgeId, points: [[ts(0), 2048 * mib], [ts(1), 2048 * mib]] },
      { name: "mem_available", labels: {}, edge: edgeId, points: [[ts(0), 1048 * mib], [ts(1), 1048 * mib]] },
      { name: "rss", labels: {}, edge: edgeId, points: [[ts(0), 200 * mib], [ts(1), 240 * mib]] },
    ]);
    const disabledPerf = buildEdgePerformance(
      disabledChart,
      edgeId,
      chartIntervals(disabledChart, disabledRange, { completedOnly: true, now: disabledRange.to }),
    );
    render(
      <EdgePerformanceView
        perf={disabledPerf}
        stepS={stepS}
        range={disabledRange}
        online
        hasReported
        tail={false}
        onTailChange={() => {}}
      />,
    );

    const disabledCpu = screen.getByRole("slider", { name: "Router CPU" });
    const disabledMem = screen.getByRole("slider", { name: "Router Memory" });
    fireEvent.focus(disabledCpu);
    expect(disabledCpu.getAttribute("aria-valuetext")).toContain("CPU (%) 20, Picket Edge 5, Other + helper 15, Firewall helper not reported");
    fireEvent.focus(disabledMem);
    expect(disabledMem.getAttribute("aria-valuetext")).toContain("Memory (MiB) 1,000, Picket Edge 200, Other + helper 800, Firewall helper not reported");

    const edgeBtn = screen.getByRole("button", { name: "Picket Edge" });
    const helperBtn = screen.getByRole("button", { name: "Firewall helper" });
    const otherBtn = screen.getByRole("button", { name: "Other" });

    // Isolating Picket Edge shows Edge CPU and Memory without gaps.
    fireEvent.click(edgeBtn);
    expect(screen.getByRole("slider", { name: "Picket Edge CPU" }).querySelectorAll(".bucket.missing")).toHaveLength(0);
    expect(screen.getByRole("slider", { name: "Picket Edge Memory" }).querySelectorAll(".bucket.missing")).toHaveLength(0);

    // Combined Picket Edge + Firewall helper must NOT treat absent helper as 0.
    fireEvent.click(helperBtn);
    expect(screen.getByText("No CPU readings in this time range.")).toBeInTheDocument();
    expect(screen.getByText("No memory readings in this time range.")).toBeInTheDocument();

    // Helper-only shows no readings.
    fireEvent.click(edgeBtn);
    expect(screen.getByText("No CPU readings in this time range.")).toBeInTheDocument();
    expect(screen.getByText("No memory readings in this time range.")).toBeInTheDocument();

    // Other-only shows no readings.
    fireEvent.click(helperBtn);
    fireEvent.click(otherBtn);
    expect(screen.getByText("No CPU readings in this time range.")).toBeInTheDocument();
    expect(screen.getByText("No memory readings in this time range.")).toBeInTheDocument();

    // Combined Picket Edge + Other must NOT treat unmeasured Other as 0.
    fireEvent.click(edgeBtn);
    expect(screen.getByText("No CPU readings in this time range.")).toBeInTheDocument();
    expect(screen.getByText("No memory readings in this time range.")).toBeInTheDocument();

    cleanup();

    // 2. Mixed 5-step timeline on BOTH CPU and Memory:
    //    step 0: helper absent (disabled/unavailable)
    //    step 1: helper recovered (> 0)
    //    step 2: helper truly zero (0)
    //    step 3: router totals missing, Edge valid, helper absent
    //    step 4: router totals missing, Edge valid, helper valid (> 0)
    const mixedRange: TimeSpan = { from: t0, to: t0 + 5 * stepS * 1000 };
    const mixedChart = makeChart(stepS, mixedRange.from, mixedRange.to, [
      { name: "host_cpu_busy_ratio", labels: {}, edge: edgeId, points: [[ts(0), 0.2], [ts(1), 0.2], [ts(2), 0.2], [ts(3), null], [ts(4), null]] },
      { name: "host_cpu_count", labels: {}, edge: edgeId, points: [[ts(0), 2], [ts(1), 2], [ts(2), 2], [ts(3), 2], [ts(4), 2]] },
      { name: "cpu_ms.edge", labels: {}, edge: edgeId, points: [[ts(0), 6_000], [ts(1), 6_000], [ts(2), 6_000], [ts(3), 7_200], [ts(4), 8_400]] },
      { name: "cpu_ms.helper", labels: {}, edge: edgeId, points: [[ts(0), null], [ts(1), 1_200], [ts(2), 0], [ts(3), null], [ts(4), 2_400]] },
      { name: "host_mem_size", labels: {}, edge: edgeId, points: [[ts(0), 2048 * mib], [ts(1), 2048 * mib], [ts(2), 2048 * mib], [ts(3), null], [ts(4), null]] },
      { name: "mem_available", labels: {}, edge: edgeId, points: [[ts(0), 1048 * mib], [ts(1), 1048 * mib], [ts(2), 1048 * mib], [ts(3), null], [ts(4), null]] },
      { name: "rss", labels: {}, edge: edgeId, points: [[ts(0), 200 * mib], [ts(1), 200 * mib], [ts(2), 200 * mib], [ts(3), 210 * mib], [ts(4), 220 * mib]] },
      { name: "cgroup_mem.helper_rss", labels: {}, edge: edgeId, points: [[ts(0), null], [ts(1), 20 * mib], [ts(2), 0], [ts(3), null], [ts(4), 30 * mib]] },
    ]);
    const mixedPerf = buildEdgePerformance(
      mixedChart,
      edgeId,
      chartIntervals(mixedChart, mixedRange, { completedOnly: true, now: mixedRange.to }),
    );
    render(
      <EdgePerformanceView
        perf={mixedPerf}
        stepS={stepS}
        range={mixedRange}
        online
        hasReported
        tail={false}
        onTailChange={() => {}}
      />,
    );

    const missingFlags = (name: string) =>
      Array.from(screen.getByRole("slider", { name }).querySelectorAll(".bucket")).map((el) =>
        el.classList.contains("missing"),
      );

    // All-selected: steps 0..2 present, steps 3..4 missing (no router total).
    expect(missingFlags("Router CPU")).toEqual([false, false, false, true, true]);
    expect(missingFlags("Router Memory")).toEqual([false, false, false, true, true]);
    const routerCpu = screen.getByRole("slider", { name: "Router CPU" });
    fireEvent.focus(routerCpu);
    expect(routerCpu.getAttribute("aria-valuetext")).toContain("Firewall helper not reported");
    fireEvent.keyDown(routerCpu, { key: "ArrowRight" });
    expect(routerCpu.getAttribute("aria-valuetext")).toContain("Picket Edge 5, Firewall helper 1, Other 14");
    expect(routerCpu.getAttribute("aria-valuetext")).not.toContain("Firewall helper not reported");
    fireEvent.keyDown(routerCpu, { key: "ArrowRight" });
    expect(routerCpu.getAttribute("aria-valuetext")).toContain("Picket Edge 5, Firewall helper 0, Other 15");
    expect(routerCpu.getAttribute("aria-valuetext")).not.toContain("Firewall helper not reported");
    fireEvent.blur(routerCpu);

    const fEdge = screen.getByRole("button", { name: "Picket Edge" });
    const fHelper = screen.getByRole("button", { name: "Firewall helper" });
    const fOther = screen.getByRole("button", { name: "Other" });

    // Process-only ["Picket Edge"]: ALL 5 steps visible on BOTH CPU and Memory (including absent-helper and missing-router steps).
    fireEvent.click(fEdge);
    expect(missingFlags("Picket Edge CPU")).toEqual([false, false, false, false, false]);
    expect(missingFlags("Picket Edge Memory")).toEqual([false, false, false, false, false]);

    // Combined ["Picket Edge", "Firewall helper"]: steps 0 & 3 are missing gaps; steps 1, 2 (zero helper), and 4 (missing router total) are present.
    fireEvent.click(fHelper);
    expect(missingFlags("Picket Edge + Firewall helper CPU")).toEqual([true, false, false, true, false]);
    expect(missingFlags("Picket Edge + Firewall helper Memory")).toEqual([true, false, false, true, false]);

    // Helper-only ["Firewall helper"]: steps 0 & 3 missing; step 2 (truly zero) is NOT missing and reads 0.
    fireEvent.click(fEdge);
    expect(missingFlags("Firewall helper CPU")).toEqual([true, false, false, true, false]);
    expect(missingFlags("Firewall helper Memory")).toEqual([true, false, false, true, false]);
    const helperCpu = screen.getByRole("slider", { name: "Firewall helper CPU" });
    fireEvent.focus(helperCpu);
    fireEvent.keyDown(helperCpu, { key: "ArrowRight" });
    fireEvent.keyDown(helperCpu, { key: "ArrowRight" });
    expect(helperCpu.getAttribute("aria-valuetext")).toContain("CPU (%) 0");
    expect(helperCpu.getAttribute("aria-valuetext")).not.toContain("Data unavailable");
    const helperMem = screen.getByRole("slider", { name: "Firewall helper Memory" });
    fireEvent.focus(helperMem);
    fireEvent.keyDown(helperMem, { key: "ArrowRight" });
    fireEvent.keyDown(helperMem, { key: "ArrowRight" });
    expect(helperMem.getAttribute("aria-valuetext")).toContain("Memory (MiB) 0");
    expect(helperMem.getAttribute("aria-valuetext")).not.toContain("Data unavailable");

    // Other-only ["Other"]: steps 0, 3, 4 missing; steps 1 & 2 present.
    fireEvent.click(fHelper);
    fireEvent.click(fOther);
    expect(missingFlags("Other CPU")).toEqual([true, false, false, true, true]);
    expect(missingFlags("Other Memory")).toEqual([true, false, false, true, true]);

    // Combined ["Other", "Picket Edge"]: steps 0, 3, 4 missing (never fabricates Other); steps 1 & 2 present.
    fireEvent.click(fEdge);
    expect(missingFlags("Other + Picket Edge CPU")).toEqual([true, false, false, true, true]);
    expect(missingFlags("Other + Picket Edge Memory")).toEqual([true, false, false, true, true]);
  });
});

describe("Administration demo password form", () => {
  function renderDemoAdmin() {
    const demo = session();
    const data = demo.read();
    const changed = vi.fn();
    render(<Administration ctx={{ demo, data, changed, go: noopGo }} />);
    return {
      demo,
      changed,
      current: () => screen.getByLabelText<HTMLInputElement>("Current password"),
      next: () => screen.getByLabelText<HTMLInputElement>("New password"),
      repeat: () => screen.getByLabelText<HTMLInputElement>("Confirm new password"),
      submit: () => screen.getByRole("button", { name: "Change password" }),
    };
  }

  function fillPasswords(
    form: ReturnType<typeof renderDemoAdmin>,
    current: string,
    next: string,
    repeat: string,
  ) {
    fireEvent.change(form.current(), { target: { value: current } });
    fireEvent.change(form.next(), { target: { value: next } });
    fireEvent.change(form.repeat(), { target: { value: repeat } });
  }

  it("distinguishes current and new password fields, links the simulation note, omits hidden username, and avoids native required", () => {
    const form = renderDemoAdmin();
    const note = screen.getByText("Use made-up passwords. This preview discards them and keeps you signed in.");
    expect(note.id).toBeTruthy();

    expect(form.current()).toHaveAttribute("autocomplete", "current-password");
    expect(form.current()).toHaveAttribute("name", "demo-current-password");
    expect(form.current()).toHaveAttribute("aria-describedby", note.id);
    expect(form.current()).not.toBeRequired();

    expect(form.next()).toHaveAttribute("autocomplete", "new-password");
    expect(form.next()).toHaveAttribute("name", "demo-new-password");
    expect(form.next()).toHaveAttribute("aria-describedby", note.id);
    expect(form.next()).not.toBeRequired();

    expect(form.repeat()).toHaveAttribute("autocomplete", "new-password");
    expect(form.repeat()).toHaveAttribute("name", "demo-confirm-password");
    expect(form.repeat()).toHaveAttribute("aria-describedby", note.id);
    expect(form.repeat()).not.toBeRequired();

    expect(document.querySelector('input[name="username"], input[autocomplete="username"]')).toBeNull();
  });

  it("allows equal current and new passwords, short inputs, and exact 1,024-byte UTF-8 values without persisting them", () => {
    localStorage.clear();
    sessionStorage.clear();
    const form = renderDemoAdmin();

    // Equal current and new passwords are valid (matching Core and live Administration).
    fillPasswords(form, "same-demo-pw", "same-demo-pw", "same-demo-pw");
    fireEvent.click(form.submit());

    expect(form.changed).toHaveBeenCalledWith("Password change simulated");
    expect(form.current().value).toBe("");
    expect(form.next().value).toBe("");
    expect(form.repeat().value).toBe("");
    expect(form.demo.access.changedAt).toBeGreaterThan(0);
    expect(JSON.stringify(form.demo.access)).not.toContain("same-demo-pw");
    expect(localStorage).toHaveLength(0);
    expect(sessionStorage).toHaveLength(0);

    // Short Unicode passwords (no minimum length floor) succeed.
    fillPasswords(form, "old", "é 🔑!", "é 🔑!");
    fireEvent.click(form.submit());
    expect(form.changed).toHaveBeenCalledTimes(2);

    // Exact 1,024-byte UTF-8 boundary (512 × 2-byte "é" = 1,024 bytes) succeeds.
    const exact1024 = "é".repeat(512);
    fillPasswords(form, "old", exact1024, exact1024);
    fireEvent.click(form.submit());
    expect(form.changed).toHaveBeenCalledTimes(3);
    expect(JSON.stringify(form.demo.access)).not.toContain(exact1024);
  });

  it("validates current password, new password policy (empty, control chars, >1,024 UTF-8 bytes), then confirmation match", () => {
    const form = renderDemoAdmin();

    // 1. Empty current password is reported first even when new/confirm mismatch.
    fillPasswords(form, "", "new-pass", "different");
    fireEvent.click(form.submit());
    expect(screen.getByRole("alert")).toHaveTextContent("Enter the current password.");

    // 2. Empty new password is reported before mismatch.
    fillPasswords(form, "current-pass", "", "confirm-only");
    fireEvent.click(form.submit());
    expect(screen.getByRole("alert")).toHaveTextContent("Enter a new password.");

    // 3. Control characters (ASCII and C1) are checked before confirmation mismatch.
    for (const invalid of ["a\tb", "a\u0085b", "a\u0000b"]) {
      fillPasswords(form, "current-pass", invalid, "other");
      fireEvent.click(form.submit());
      expect(screen.getByRole("alert")).toHaveTextContent(PASSWORD_CONTROL_HINT);
    }

    // 4. Over 1,024 UTF-8 bytes (both multi-byte and ASCII) is rejected before mismatch.
    for (const tooLong of ["é".repeat(513), "x".repeat(1025)]) {
      fillPasswords(form, "current-pass", tooLong, "other");
      fireEvent.click(form.submit());
      expect(screen.getByRole("alert")).toHaveTextContent("Use at most 1,024 bytes.");
    }

    // 5. Mismatched confirmation fails and preserves typed inputs.
    fillPasswords(form, "current-pass", "valid-new", "mismatch");
    fireEvent.click(form.submit());
    expect(screen.getByRole("alert")).toHaveTextContent("The new passwords don’t match.");
    expect(form.current().value).toBe("current-pass");
    expect(form.next().value).toBe("valid-new");
    expect(form.repeat().value).toBe("mismatch");

    expect(form.changed).not.toHaveBeenCalled();
    expect(form.demo.access.changedAt).toBe(0);
  });

  it("blocks pasted control characters in new and confirmation fields until edited, while allowing paste into current", () => {
    const form = renderDemoAdmin();

    // Current password is never restricted on paste so existing passwords can be entered.
    const currentPaste = fireEvent.paste(form.current(), {
      clipboardData: { getData: () => "existing\nvalue" },
    });
    expect(currentPaste).toBe(true);
    expect(screen.queryByText("Password not pasted")).toBeNull();

    // Pasting control characters into New password prevents the paste and disables submission.
    fireEvent.change(form.current(), { target: { value: "current-pass" } });
    const newPaste = fireEvent.paste(form.next(), {
      clipboardData: { getData: () => "two\nlines" },
    });
    expect(newPaste).toBe(false);
    expect(screen.getByText("Password not pasted")).toBeInTheDocument();
    expect(screen.getByText(PASSWORD_CONTROL_HINT)).toBeInTheDocument();
    expect(form.submit()).toBeDisabled();

    // Editing New password clears the paste warning and re-enables submission.
    fireEvent.change(form.next(), { target: { value: "clean-pass" } });
    expect(screen.queryByText("Password not pasted")).toBeNull();
    expect(form.submit()).toBeEnabled();

    // Pasting C1 control characters into Confirm new password also blocks paste until cancelled.
    const repeatPaste = fireEvent.paste(form.repeat(), {
      clipboardData: { getData: () => "a\u0085b" },
    });
    expect(repeatPaste).toBe(false);
    expect(screen.getByText("Password not pasted")).toBeInTheDocument();
    expect(form.submit()).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText("Password not pasted")).toBeNull();
    expect(form.current().value).toBe("");
    expect(form.next().value).toBe("");
    expect(form.repeat().value).toBe("");
  });
});

describe("demo Diagnostics source identity, All kept range, offline gateway link, and multiline logs (#1175, #1176, #1181)", () => {
  it("keeps a demo gateway with id 'core' distinct from Picket Core, supports All kept, and preserves multiline log text", async () => {
    const demo = session();
    const baseData = demo.read();
    const coreEdge = { ...baseData.edges[0]!, id: "core", name: "Core Gateway", gatewayId: "gw-core", online: true };
    const offlineEdge = { ...baseData.edges[0]!, id: "e-down", name: "Down Gateway", gatewayId: "gw-down", online: false };
    const data: Data = {
      ...baseData,
      edges: [coreEdge, offlineEdge],
      edge: (id: string) => {
        if (id === "core") return "Core Gateway";
        if (id === "e-down") return "Down Gateway";
        return baseData.edge(id);
      },
    };

    const logCalls: Array<{ source: Parameters<Session["logs"]>[0]; process: string; since: number | null }> = [];
    const customDemo = {
      ...demo,
      logs(source: Parameters<Session["logs"]>[0], process: string, since: number | null) {
        logCalls.push({ source, process, since });
        return {
          records: [
            {
              id: `row-${process}`,
              at: "2026-12-19T12:00:00Z",
              severity: "error" as const,
              target: process === "edge" ? "picket::diag" : "",
              text: "line 1\nline 2\u0007\nline 3",
            },
          ],
          gaps: new Set<"dropped" | "restarted" | "removed" | "unreadable">(),
        };
      },
    } as Session;

    const navigated: unknown[][] = [];
    const go = Object.assign((...args: unknown[]) => navigated.push(args), {
      link: (...args: unknown[]) => ({ href: `#${args.filter(Boolean).join("/")}`, onClick: () => {} }),
    }) as unknown as Go;

    // 1. Selecting gateway with id "core" via "edge:core" stays distinct from Core.
    const view1 = render(
      <DiagnosticsPage ctx={{ demo: customDemo, data, changed: () => {}, go }} source="edge:core" search="" />,
    );
    const sourceTrigger = screen.getByRole("combobox", { name: "Log source" });
    expect(sourceTrigger).toHaveTextContent("Core Gateway");
    fireEvent.click(sourceTrigger);
    expect(await screen.findByRole("option", { name: "Picket Core" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: /Core Gateway/ })).toBeInTheDocument();
    fireEvent.keyDown(sourceTrigger, { key: "Escape" });

    expect(logCalls.some((c) => typeof c.source === "object" && c.source.kind === "edge")).toBe(true);
    // Multiline log text keeps line breaks while escaping control characters (\x07).
    const cells = Array.from(document.querySelectorAll(".log-lines tbody td:last-child"));
    expect(cells.some((td) => td.textContent.includes("line 1\nline 2\\x07\nline 3"))).toBe(true);

    // Selecting "All kept" calls demo.logs with since = null.
    logCalls.length = 0;
    fireEvent.click(screen.getByRole("combobox", { name: "Log range" }));
    const allKeptOpt = await screen.findByRole("option", { name: "All kept" });
    fireEvent.pointerDown(allKeptOpt);
    fireEvent.pointerUp(allKeptOpt);
    fireEvent.click(allKeptOpt);
    expect(logCalls.length).toBeGreaterThan(0);
    expect(logCalls.every((c) => c.since === null)).toBe(true);
    view1.unmount();

    // 2. Offline gateway links back to the gateway page as well as Core logs.
    render(<DiagnosticsPage ctx={{ demo: customDemo, data, changed: () => {}, go }} source="edge:e-down" search="" />);
    expect(screen.getByRole("link", { name: "Open gateway" })).toHaveAttribute("href", "#unifi/gw-down");
    expect(screen.getByRole("link", { name: "Search Core logs" })).toHaveAttribute("href", "#diagnostics/core/e-down");
  });
});

describe("input method candidate keys", () => {
  const composing = [{ isComposing: true }, { isComposing: false, keyCode: 229 }];

  it.each(["profile", "device"] as const)("leaves a single %s match alone until ordinary Enter", (kind) => {
    const options = Array.from({ length: 7 }, (_, index) => {
      const id = `entry-${index}`;
      return { id, label: id, text: id };
    });
    const change = vi.fn();
    render(<FilterPanel groups={[{ kind, options }]} selected={{}} onChange={change} clear={() => {}} />);
    const input = screen.getByRole("searchbox");
    fireEvent.change(input, { target: { value: "entry-4" } });
    fireEvent.compositionStart(input);
    fireEvent.compositionEnd(input);
    for (const ime of composing) expect(fireEvent.keyDown(input, { key: "Enter", ...ime })).toBe(true);
    expect(change).not.toHaveBeenCalled();
    expect(input).toHaveValue("entry-4");
    expect(screen.getByRole("button", { name: "entry-4" })).toHaveAttribute("aria-pressed", "false");
    fireEvent.keyDown(input, { key: "Enter" });
    expect(change).toHaveBeenCalledExactlyOnceWith(kind, "entry-4");
  });

  it("keeps the edited title open until an ordinary Enter saves once", () => {
    const demo = session();
    const data = demo.read();
    const profile = data.profiles[0]!;
    const edit = vi.spyOn(demo, "editProfile");
    const ctx: DetailProps = {
      demo, data, go: noopGo, range: preset(24), tab: "Overview", nameDraft: [profile.name, () => {}],
      changed: () => {}, createDependency: () => {}, openTrial: () => {}, healthSource: ["", () => {}],
      duplicate: () => ({ href: "#", onClick: () => {} }), overridesOnly: false, toggleOverrides: () => {},
      setTab: Object.assign(() => {}, { link: () => ({ href: "#", onClick: () => {} }), list: () => {} }),
    };
    render(<RecordTitle page="profiles" id={profile.id} saved={profile.name} ctx={ctx}>{profile.name}</RecordTitle>);
    fireEvent.click(screen.getByRole("button", { name: "Rename " + profile.name }));
    const input = screen.getByLabelText("Rename");
    fireEvent.change(input, { target: { value: "家庭" } });
    fireEvent.compositionStart(input);
    fireEvent.compositionEnd(input);
    for (const ime of composing) {
      expect(fireEvent.keyDown(input, { key: "Enter", ...ime })).toBe(true);
      expect(fireEvent.keyDown(input, { key: "Escape", ...ime })).toBe(true);
    }
    expect(input).toHaveFocus();
    expect(edit).not.toHaveBeenCalled();
    fireEvent.keyDown(input, { key: "Enter" });
    expect(edit).toHaveBeenCalledExactlyOnceWith(profile.id, { name: "家庭" });
    expect(input).not.toBeInTheDocument();
  });

  it("keeps Source feeds search and selection stable during composition", async () => {
    const select = vi.fn();
    render(<MembershipChoices title="Source feeds" options={[{ id: "a", name: "Family" }, { id: "b", name: "Office" }]}
      selected={["b"]} select={select} />);
    fireEvent.click(screen.getByLabelText("Source feeds"));
    const input = await screen.findByLabelText("Search source feeds");
    fireEvent.change(input, { target: { value: "Family" } });
    const match = await screen.findByRole("option", { name: "Family" });
    fireEvent.compositionStart(input);
    fireEvent.compositionEnd(input);
    for (const ime of composing) fireEvent.keyDown(input, { key: "Enter", ...ime });
    expect(select).not.toHaveBeenCalled();
    expect(input).toHaveValue("Family");
    expect(match).toHaveAttribute("aria-selected", "false");
    fireEvent.keyDown(input, { key: "Enter" });
    expect(select).toHaveBeenCalledTimes(1);
    expect(select.mock.calls[0]?.[0]).toEqual(["b", "a"]);
  });
});
