// Review fixes for the UI at b3c771a (dev/briefs/fix-b3c-ui.md; reviews dev/briefs/r07/ui-opus.md
// and ui-codex.md, Codex's repro tests reused): U3 a Backtest `k` or Days the browser can't read
// as a number is refused in the form; U5 an event during a first read in flight reads again after
// it; U6 Run always asks core. The LAN CA's (U1, U2, U4 and U5's `lanca_served`) are with the
// feature, in features/lan-ca/.
import { describe, expect, it } from "vitest";
import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryObserver } from "@tanstack/react-query";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5, capturedEvent } from "@/test/core-w5";
import { alertFrame, feedRunFrame, jobFrame, truncatedAlertFrame } from "@/test/events";
import { applyEvent } from "@/api/events";
import { qk } from "@/api/queries";
import type { UiEventFrame } from "@/api/types";

const T = { timeout: 8000 };
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

const lancaEvent = (event: string) => (W5.events.lanca as Extract<UiEventFrame, { type: "lanca" }>[]).find((f) => f.data.event === event)!;

describe("U3: a Backtest field the browser can't read as a number (validity.badInput)", () => {
  /**
   * jsdom doesn't model badInput (its number input reads "1e" or "-" as "" with badInput false),
   * so the field's validity is stubbed as a browser sets it, while the typed text is one.
   */
  const stubBadInput = (input: HTMLElement) => {
    const state = { bad: false };
    Object.defineProperty(input, "validity", { configurable: true, get: () => ({ valid: !state.bad, badInput: state.bad }) });
    return state;
  };

  it("refuses k and Days in the form with the range, sends nothing, and takes them again once readable", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi();
    renderApp("/feed-providers/hagezi?tab=backtest");
    await screen.findByRole("table", { name: "Backtest" }, T);
    const sent = () => gets(calls, "/feed-providers/hagezi/backtest");
    const k = screen.getByLabelText("k");
    const days = screen.getByLabelText("Days");
    const run = screen.getByRole("button", { name: "Run" });
    const kBad = stubBadInput(k);
    // "1e": the value reads "" (blank: each of 1, 2, 3 and 5) while the field shows "1e".
    await user.type(k, "1");
    kBad.bad = true;
    await user.type(k, "e");
    expect(screen.getByText("A number from 0.1 to 50.")).toBeInTheDocument();
    expect(k).toHaveAttribute("aria-invalid", "true");
    expect(run).toBeDisabled();
    fireEvent.submit(screen.getByRole("form", { name: "Backtest settings" }));
    await pause(100);
    expect(sent()).toHaveLength(1);
    // Cleared: blank again, core's own set of k.
    kBad.bad = false;
    await user.clear(k);
    expect(screen.getByText("0.1 to 50; blank for each of 1, 2, 3 and 5.")).toBeInTheDocument();
    expect(run).toBeEnabled();
    // "-" alone: the value stays "", so only the input event says so (no change event).
    kBad.bad = true;
    await user.type(k, "-");
    expect(screen.getByText("A number from 0.1 to 50.")).toBeInTheDocument();
    expect(run).toBeDisabled();
    kBad.bad = false;
    await user.clear(k);
    expect(run).toBeEnabled();
    // Days the same, in its own words: not "Enter a number" while the field shows one.
    const daysBad = stubBadInput(days);
    await user.clear(days);
    expect(screen.getByText("Enter a whole number from 1 to 60.")).toBeInTheDocument();
    daysBad.bad = true;
    await user.type(days, "-");
    expect(screen.getByText("A whole number from 1 to 60.")).toBeInTheDocument();
    expect(days).toHaveAttribute("aria-invalid", "true");
    expect(run).toBeDisabled();
    daysBad.bad = false;
    await user.clear(days);
    await user.type(days, "30");
    expect(run).toBeEnabled();
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(2), T);
    expect(Object.fromEntries(sent()[1]!.query)).toEqual({ days: "30" });
  });
});

describe("U5: an event during a first read in flight reads again after it", () => {

  it("every event's reads: a first read in flight lands, then one more read follows it (unit; fix-95e V1: never cancelled)", async () => {
    // Each event type and a query it reads again, from a first read in flight.
    const frames: [UiEventFrame | { type: string; data: unknown }, readonly unknown[]][] = [
      [alertFrame([{ id: 1, kind: "dnssec_bogus" }]), ["alerts", "list"]],
      [truncatedAlertFrame(), qk.config("feeds")],
      [{ type: "edge_status", data: { edge: "e1", event: "heartbeat" } }, qk.edges],
      [capturedEvent("dnssec_queued"), qk.dnssecQueue],
      [{ type: "dnssec", data: { outcomes: { bogus: 1 } } }, qk.dnssecQueue],
      [capturedEvent("lanca_served"), qk.settings],
      [lancaEvent("rotated"), qk.identity],
      [{ type: "temp_allow", data: { edges: ["e1"], edges_truncated: false } }, [...qk.tempAllows, "active", "e1"]],
      [feedRunFrame([{ feed: "f1", run: 1 }]), qk.config("feeds")],
      [feedRunFrame([{ feed: "f1", run: 1 }]), qk.provider("hagezi", "status")], // not a backtest: only Run reads it (final check GC1)
      [{ type: "bundle_version", data: {} }, qk.safety_findings_by_reference],
      [jobFrame("feed_ingest", "f1", "end", { dropped: 1 }), ["feeds", "f1", "runs"]],
    ];
    for (const [frame, key] of frames) {
      const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 60_000 } } });
      const answers: ((v: string) => void)[] = [];
      // An active first read: an observer, its read out, no data yet.
      const observer = new QueryObserver(qc, { queryKey: key, queryFn: () => new Promise<string>((r) => answers.push(r)) });
      const stop = observer.subscribe(() => {});
      await waitFor(() => expect(answers).toHaveLength(1));
      applyEvent(qc, frame);
      applyEvent(qc, frame);
      await pause(10);
      const what = `${frame.type} → ${key.join("/")}`;
      expect(answers.length, `${what}: not cancelled`).toBe(1);
      // The read's answer lands; its invalidation isn't cleared with nothing read after it.
      answers[0]!("before");
      await waitFor(() => expect(qc.getQueryData(key)).toBe("before"));
      await waitFor(() => expect(answers.length, `${what}: one read after`).toBe(2));
      answers[1]!("after");
      await waitFor(() => expect(qc.getQueryData(key)).toBe("after"));
      await pause(10);
      expect(answers.length, `${what}: one read after, for both events`).toBe(2);
      expect(qc.getQueryState(key)?.isInvalidated).toBe(false);
      stop();
    }
  });

  it("an inactive query's read in flight (a fetchQuery's) isn't cancelled: its caller gets it, and the query is then marked stale, unread (unit; fix-95e V1)", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const answers: ((v: string) => void)[] = [];
    const read = qc.query({ queryKey: qk.settings, queryFn: () => new Promise<string>((r) => answers.push(r)) });
    await waitFor(() => expect(answers).toHaveLength(1));
    applyEvent(qc, capturedEvent("lanca_served"));
    await pause(20);
    expect(answers).toHaveLength(1);
    answers[0]!("before");
    await expect(read).resolves.toBe("before");
    // Stale once it lands, so whoever reads it next reads core again; nobody shows it now.
    await waitFor(() => expect(qc.getQueryState(qk.settings)?.isInvalidated).toBe(true));
    await pause(20);
    expect(answers).toHaveLength(1);
    expect(qc.getQueryState(qk.settings)?.fetchStatus).toBe("idle");
    // Nothing in flight: only marked stale, nothing read (nobody shows it).
    applyEvent(qc, capturedEvent("lanca_served"));
    await pause(20);
    expect(answers).toHaveLength(1);
    expect(qc.getQueryState(qk.settings)?.isInvalidated).toBe(true);
  });
});

describe("U6: Run always asks core", () => {
  it("a second Run with the same Days and k reads again, fresh or stale, and so does a Run back to values read before", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi();
    const { queryClient } = renderApp("/feed-providers/hagezi?tab=backtest");
    await screen.findByRole("table", { name: "Backtest" }, T);
    const sent = () => gets(calls, "/feed-providers/hagezi/backtest");
    const run = screen.getByRole("button", { name: "Run" });
    const k = screen.getByLabelText("k");
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(2), T);
    // At once, with the answer still fresh.
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(3), T);
    expect(Object.fromEntries(sent()[2]!.query)).toEqual({ days: "7" });
    // Older than the 15 s the UI keeps an answer fresh, without a focus or another refetch (Codex).
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    const key = [...qk.provider("hagezi", "backtest"), 7, null];
    act(() => {
      queryClient.setQueryData(key, queryClient.getQueryData(key), { updatedAt: Date.now() - 60_000 });
    });
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(4), T);
    // k 1, then 2, then 1 again: the third Run reads k 1 again, not the answer kept for it.
    await user.type(k, "1");
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(5), T);
    await user.clear(k);
    await user.type(k, "2");
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(6), T);
    await user.clear(k);
    await user.type(k, "1");
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(7), T);
    expect(sent().map((c) => c.query.get("k"))).toEqual([null, null, null, null, "1", "2", "1"]);
  });
});
