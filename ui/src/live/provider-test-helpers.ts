import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect } from "vitest";
import type { ProviderFile, ProviderStatus, ProxyDef, SecretView } from "@/api/types";

export async function chooseComboboxOption(label: string, optionLabel: string) {
  fireEvent.click(await screen.findByRole("combobox", { name: label }));
  const opt = await screen.findByRole("option", { name: optionLabel });
  fireEvent.pointerDown(opt);
  fireEvent.mouseUp(opt);
  fireEvent.click(opt);
}

/** Chooses in a list's Filter panel, in the group it opens on or in `group`, and closes it again. */
export async function chooseFilter(option: string, group?: string) {
  fireEvent.click(await screen.findByRole("button", { name: "Filter" }));
  const panel = within(await screen.findByRole("dialog", { name: "Filter" }));
  // A group's name is followed by how many are chosen in it.
  if (group) fireEvent.click(panel.getByRole("button", { name: new RegExp(String.raw`^${group}\d*$`) }));
  fireEvent.click(await panel.findByRole("button", { name: option }));
  fireEvent.keyDown(panel.getByText("Clear all"), { key: "Escape" });
  await waitFor(() => expect(screen.queryByRole("dialog", { name: "Filter" })).not.toBeInTheDocument());
}

export function makeProviderFile(overrides: Partial<ProviderFile> & { file: string }): ProviderFile {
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
    previews: [],
    ...overrides,
  };
}

export function makeProviderStatus(
  overrides: Partial<ProviderStatus> & { provider: string; name: string },
): ProviderStatus {
  return {
    module: "github",
    enabled: true,
    checking: false,
    checks_24h: 1,
    failures_24h: 0,
    feeds: [],
    lists_files: true,
    listing: null,
    listing_incomplete: false,
    pending_review: 0,
    skipped: { provider_cap: 0, install_limit: 0, pending: 0, cap: 50, limit: 100 },
    trigger: "dynamic",
    next_check: null,
    last_check: null,
    last_ok: null,
    failing_since: null,
    paused_until: null,
    k: null,
    k_choice: null,
    sqs: null,
    nudged_at: null,
    source_version: "1",
    ...overrides,
  };
}

export function makeProxy(
  overrides: Partial<ProxyDef> & { id: string; name: string },
): ProxyDef {
  return {
    address: "192.0.2.10:3128",
    protocol: "http",
    reachable_from: { core: true, edges: "all" },
    ...overrides,
  };
}

export function makeSecret(
  overrides: Partial<SecretView> & { name: string },
): SecretView {
  return {
    display_name: overrides.name,
    edges: [],
    has_value: true,
    reference: `\${secret:${overrides.name}}`,
    source: "local",
    source_unavailable: false,
    writable: true,
    updated_at: "2026-12-19T10:00:00Z",
    ...overrides,
  };
}
