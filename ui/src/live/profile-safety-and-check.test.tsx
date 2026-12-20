import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { ProfileUsage } from "@/api/types";
import { qk } from "@/api/queries/keys";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeProfile(id: string, name: string, overrides: Record<string, unknown> = {}) {
  return {
    id,
    name,
    dns_name: id,
    colour: "teal",
    upstream_group: "cf",
    block: [],
    allow: [],
    trial_bundles: [],
    forward_zones: [],
    lookup_providers: [],
    block_response: { type: "null_ip", ttl: 60 },
    temporary_allows: { self_service: false, ips: false, max_duration: "1d" },
    ...overrides,
  };
}

function makeResolved(profile: Record<string, unknown>, revision: string, storedOverride?: Record<string, unknown>) {
  return {
    stored: storedOverride ?? {
      id: profile.id,
      name: profile.name,
      dns_name: profile.dns_name,
      colour: profile.colour,
      upstream_group: profile.upstream_group,
      block: profile.block,
      allow: profile.allow,
      trial_bundles: profile.trial_bundles,
      forward_zones: profile.forward_zones,
      lookup_providers: profile.lookup_providers,
    },
    effective: profile,
    inherited: {},
    revision,
  };
}

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

describe("profile draft protection, conflicts, delete guard, and hosts check (#1306-#1309)", () => {
  it("keeps edits and original revision across a failed resolved refresh and guards closing an edited duplicate (#1306)", async () => {
    let failResolved = false;
    let rev = "rev-1";
    let storedName = "Kids";
    const puts: Call[] = [];

    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: () => ({ items: [makeProfile("kids", storedName)], next_cursor: null }),
      },
      {
        method: "GET",
        path: "/profiles/kids/resolved",
        refuses: true,
        body: () => {
          if (failResolved) {
            return reply(503, { error: { code: "unavailable", message: "core temporarily unavailable" } });
          }
          return makeResolved(makeProfile("kids", storedName), rev);
        },
      },
      {
        method: "PUT",
        path: "/profiles/kids",
        refuses: true,
        body: (c: Call) => {
          puts.push(c);
          const body = c.body as Record<string, unknown>;
          storedName = typeof body.name === "string" ? body.name : storedName;
          rev = "rev-2";
          return { id: "kids", entity: makeProfile("kids", storedName), warnings: [] };
        },
      },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
    ]);

    const { qc } = renderLive("/profiles/kids/settings");
    const nameInput = await screen.findByLabelText<HTMLInputElement>("Profile name");
    fireEvent.change(nameInput, { target: { value: "Kids Draft" } });

    // Background refresh fails: form stays mounted with draft intact and shows Retry.
    failResolved = true;
    await qc.refetchQueries({ queryKey: ["config", "profiles", "resolved", "kids"] });
    expect(await screen.findByText("Could not refresh profile settings")).toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Profile name").value).toBe("Kids Draft");

    // Retry succeeds with a concurrent revision change elsewhere -> save still uses original rev-1 and detects conflict.
    failResolved = false;
    storedName = "Kids Elsewhere";
    rev = "rev-remote";
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.queryByText("Could not refresh profile settings")).not.toBeInTheDocument());
    expect(screen.getByLabelText<HTMLInputElement>("Profile name").value).toBe("Kids Draft");

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile changed elsewhere")).toBeInTheDocument();
    expect(puts).toHaveLength(0);

    // Reload clears draft so Duplicate can be opened cleanly.
    fireEvent.click(screen.getByRole("button", { name: "Reload" }));
    await waitFor(() => expect(screen.queryByText("Profile changed elsewhere")).not.toBeInTheDocument());

    // Open Duplicate, edit name, click Close details -> unsaved prompt appears; Keep editing preserves draft; Discard closes.
    fireEvent.click(screen.getByRole("button", { name: /Duplicate profile/i }));
    const dupName = await screen.findByLabelText<HTMLInputElement>("Profile name");
    fireEvent.change(dupName, { target: { value: "Kids Copy Edited" } });

    fireEvent.click(screen.getByRole("button", { name: "Close details" }));
    const discardDialog = await screen.findByRole("alertdialog");
    expect(within(discardDialog).getByText("Discard unsaved changes?")).toBeInTheDocument();
    fireEvent.click(within(discardDialog).getByRole("button", { name: /Keep editing/i }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
    expect(screen.getByLabelText<HTMLInputElement>("Profile name").value).toBe("Kids Copy Edited");

    fireEvent.click(screen.getByRole("button", { name: "Close details" }));
    const discardAgain = await screen.findByRole("alertdialog");
    fireEvent.click(within(discardAgain).getByRole("button", { name: /Discard/i }));
    await waitFor(() => expect(screen.queryByText("Duplicate profile", { selector: "strong" })).not.toBeInTheDocument());
  });

  it("distinguishes duplicate creation 409 and dataset_replaced from stale edits, guards single-flight overwrite, and reports failed overwrite (#1307)", async () => {
    let rev = "rev-1";
    let serverProfile = makeProfile("home", "Home", { colour: "teal" });
    let failOverwrite: "hold" | "fail" | "ok" = "hold";
    let post409Mode: "conflict" | "dataset_replaced" = "conflict";
    let holdGate = deferred();
    const putBodies: Record<string, unknown>[] = [];

    mockApi([
      { method: "GET", path: "/profiles", body: () => ({ items: [serverProfile], next_cursor: null }) },
      { method: "GET", path: "/profiles/home/resolved", body: () => makeResolved(serverProfile, rev) },
      {
        method: "PUT",
        path: "/profiles/home",
        refuses: true,
        body: async (c: Call) => {
          putBodies.push(c.body as Record<string, unknown>);
          if (failOverwrite === "hold") {
            await holdGate.promise;
            return reply(500, { error: { code: "internal", message: "overwrite write failed" } });
          }
          if (failOverwrite === "fail") {
            return reply(500, { error: { code: "internal", message: "overwrite write failed" } });
          }
          serverProfile = { ...serverProfile, ...(c.body as Record<string, unknown>) };
          rev = "rev-3";
          return { id: "home", entity: serverProfile, warnings: [] };
        },
      },
      {
        method: "POST",
        path: "/profiles",
        refuses: true,
        body: () => {
          if (post409Mode === "dataset_replaced") {
            return reply(409, {
              error: { code: "dataset_replaced", message: "instance recovery replaced data" },
            });
          }
          return reply(409, {
            error: { code: "conflict", message: 'profile "new-prof" already exists' },
          });
        },
      },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
    ]);

    const { unmount } = renderLive("/profiles/home/settings");
    const nameInput = await screen.findByLabelText("Profile name");
    fireEvent.change(nameInput, { target: { value: "Home Mine" } });

    // Another tab changes name AND colour (overlapping name, unrelated colour).
    serverProfile = makeProfile("home", "Home Remote", { colour: "blue" });
    rev = "rev-2";

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Profile changed elsewhere")).toBeInTheDocument();
    expect(screen.getByText(/Home Mine.*replaces.*Home Remote/i)).toBeInTheDocument();

    // Double-clicking Save mine over it only sends one PUT while pending; failure retains draft and reports error.
    const overwriteBtn = screen.getByRole("button", { name: "Save mine over it" });
    fireEvent.click(overwriteBtn);
    fireEvent.click(overwriteBtn);
    await waitFor(() => expect(putBodies).toHaveLength(1));
    expect(screen.getByRole("button", { name: "Saving…" })).toBeDisabled();

    holdGate.resolve();
    expect(await screen.findByText(/overwrite write failed/i)).toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Profile name").value).toBe("Home Mine");

    // Retrying Save mine over it directly from the kept conflict banner succeeds and preserves unrelated colour change ("blue").
    failOverwrite = "ok";
    holdGate = deferred();
    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    expect(await screen.findByText("Profile saved")).toBeInTheDocument();
    expect(putBodies[1]?.name).toBe("Home Mine");
    expect(putBodies[1]?.colour).toBe("blue");

    unmount();

    // Creation duplicate ID 409 and dataset_replaced 409 never show stale-edit overwrite banner.
    renderLive("/new/profiles");
    const createGroup = await screen.findByRole("combobox", { name: /Upstream group/i });
    await waitFor(() => expect(createGroup).toHaveTextContent("Cloudflare"));
    const createName = screen.getByLabelText("Profile name");
    fireEvent.change(createName, { target: { value: "New Prof" } });
    fireEvent.click(screen.getByRole("button", { name: "Create profile" }));
    expect((await screen.findAllByText(/already exists/i)).length).toBeGreaterThan(0);
    expect(screen.queryByText("Profile changed elsewhere")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save mine over it" })).not.toBeInTheDocument();

    post409Mode = "dataset_replaced";
    fireEvent.click(screen.getByRole("button", { name: "Create profile" }));
    expect(await screen.findByText(/backup was restored|reload the page/i)).toBeInTheDocument();
    expect(screen.queryByText("Profile changed elsewhere")).not.toBeInTheDocument();
  });

  it("guards profile deletion for dirty drafts, unavailable usage, blocking network bindings, and shows controller cleanup (#1308)", async () => {
    let usageMode: "error" | "bound" | "free" = "error";
    const deletedIds: string[] = [];

    const boundUsage: ProfileUsage[] = [
      {
        profile: "guest",
        edges: ["e-home", "e-old"],
        bindings: [
          {
            id: "b-guest-1",
            edge: "e-home",
            object: "net-guest",
            name: "Guest Wi-Fi",
            name_at_bind: "Guest Wi-Fi",
            additional: false,
            state: "active",
            profile: "guest",
            renamed: false,
            created_at: "2026-12-19T00:00:00Z",
            updated_at: "2026-12-19T00:00:00Z",
          },
          {
            id: "b-guest-2",
            edge: "e-old",
            object: "net-legacy",
            name: null,
            name_at_bind: "Old VLAN",
            additional: true,
            state: "controller_changed",
            profile: "guest",
            renamed: false,
            created_at: "2026-12-19T00:00:00Z",
            updated_at: "2026-12-19T00:00:00Z",
          },
        ],
        members: [],
        objects: [],
      },
    ];
    const freeUsage: ProfileUsage[] = [
      {
        profile: "guest",
        edges: ["e-home"],
        bindings: [],
        members: [
          {
            edge: "e-home",
            kind: "client_group",
            id: "c1",
            mac: "aa:bb:cc:dd:ee:01",
            name: "Phone",
            role: "allow",
          },
        ],
        objects: [
          { edge: "e-home", kind: "client_group", role: "profile", state: "ready" },
        ],
      },
    ];

    mockApi([
      { method: "GET", path: "/profiles", body: { items: [makeProfile("guest", "Guest")], next_cursor: null } },
      { method: "GET", path: "/profiles/guest/resolved", body: makeResolved(makeProfile("guest", "Guest"), "rev-1") },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/unifi/profile-usage",
        refuses: true,
        body: () => {
          if (usageMode === "error") {
            return reply(503, { error: { code: "unavailable", message: "controller usage offline" } });
          }
          return usageMode === "bound" ? boundUsage : freeUsage;
        },
      },
      {
        method: "DELETE",
        path: "/profiles/guest",
        body: () => {
          deletedIds.push("guest");
          return { id: "guest" };
        },
      },
    ]);

    const { qc } = renderLive("/profiles/guest/settings");
    const nameInput = await screen.findByLabelText("Profile name");

    // 1. Dirty draft blocks deletion without sending DELETE.
    fireEvent.change(nameInput, { target: { value: "Guest Edited" } });
    fireEvent.click(screen.getByRole("button", { name: "Delete profile" }));
    const dirtyDialog = await screen.findByRole("dialog");
    expect(within(dirtyDialog).getByText(/Apply or cancel your changes before deleting/i)).toBeInTheDocument();
    fireEvent.click(within(dirtyDialog).getByRole("button", { name: "Close dialog" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(deletedIds).toEqual([]);

    // Cancel draft -> clean form.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    // 2. Unavailable usage disables Delete submit and offers Retry.
    fireEvent.click(screen.getByRole("button", { name: "Delete profile" }));
    const errDialog = await screen.findByRole("dialog");
    expect(within(errDialog).getByText("Could not check network bindings")).toBeInTheDocument();
    expect(within(errDialog).getByRole("button", { name: "Delete profile" })).toBeDisabled();

    // 3. Retry returns active + inactive blocking bindings -> lists both and keeps Delete disabled.
    usageMode = "bound";
    fireEvent.click(within(errDialog).getByRole("button", { name: "Retry" }));
    expect(await within(errDialog).findByText("Guest Wi-Fi")).toBeInTheDocument();
    expect(within(errDialog).getByText("Old VLAN")).toBeInTheDocument();
    expect(within(errDialog).getByText(/controller replaced/i)).toBeInTheDocument();
    expect(within(errDialog).getByRole("button", { name: "Delete profile" })).toBeDisabled();
    fireEvent.click(within(errDialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(deletedIds).toEqual([]);

    // 4. Once unbound, confirmation explains managed group/tag cleanup and deletes once confirmed.
    usageMode = "free";
    await qc.refetchQueries({ queryKey: ["unifi", "profile-usage"] });
    fireEvent.click(screen.getByRole("button", { name: "Delete profile" }));
    const okDialog = await screen.findByRole("dialog");
    expect(within(okDialog).getByText(/Picket:Default:guest/i)).toBeInTheDocument();
    expect(within(okDialog).getByText(/Picket:Allow:guest/i)).toBeInTheDocument();
    const confirmBtn = within(okDialog).getByRole("button", { name: "Delete profile" });
    expect(confirmBtn).not.toBeDisabled();
    fireEvent.click(confirmBtn);
    expect(await screen.findByText("Profile deleted")).toBeInTheDocument();
    expect(deletedIds).toEqual(["guest"]);
  });

  it("uses saved block_response in Check a name, invalidates when block_response changes, and preserves routing/cached caveats (#1309)", async () => {
    let blockResponseType: "nxdomain" | "null_ip" = "nxdomain";
    let rev = "rev-1";

    mockApi([
      {
        method: "GET",
        path: "/profiles",
        body: () => ({
          items: [
            makeProfile("home", "Home", {
              block: ["b-hosts"],
              trial_bundles: ["b-trial"],
              block_response: { type: blockResponseType, ttl: 60 },
            }),
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/profiles/home/resolved",
        body: () =>
          makeResolved(
            makeProfile("home", "Home", {
              block: ["b-hosts"],
              trial_bundles: ["b-trial"],
              block_response: { type: blockResponseType, ttl: 60 },
            }),
            rev,
          ),
      },
      { method: "GET", path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null } },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            { id: "b-hosts", name: "Hosts Block", purpose: "block", feeds: [] },
            { id: "b-trial", name: "Trial Bundle", purpose: "block", feeds: [] },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/lookup-providers", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/profile-usage", body: [] },
      {
        method: "GET",
        path: "/bundles/b-hosts/explain",
        body: {
          outcome: { host_mapping: ["192.0.2.50"] },
          matches: [{ feed: "f1", rule: "192.0.2.50 ads.example.com", kind: "host_mapping" }],
          built: "same",
        },
      },
      {
        method: "GET",
        path: "/bundles/b-trial/explain",
        body: {
          outcome: "block",
          matches: [{ feed: "f2", rule: "||ads.example.com^", kind: "block" }],
          built: "same",
        },
      },
    ]);

    const { qc } = renderLive("/profiles/home");
    const inspector = await screen.findByRole("complementary", { name: "Details" });
    const input = await within(inspector).findByLabelText("Domain name");
    const checkSection = input.closest("section")!;
    fireEvent.change(input, { target: { value: "ads.example.com" } });
    fireEvent.click(within(checkSection).getByRole("button", { name: "Check" }));

    // Under nxdomain, host_mapping is blocked (not rewritten) and does not count the trial match.
    expect(await within(checkSection).findByText("Blocked")).toBeInTheDocument();
    expect(within(checkSection).queryByText("Rewritten")).not.toBeInTheDocument();

    // Changing saved block_response to null_ip invalidates the cached result so re-checking shows Rewritten.
    blockResponseType = "null_ip";
    rev = "rev-2";
    await qc.refetchQueries({ queryKey: qk.config("profiles") });
    await qc.refetchQueries({ queryKey: ["config", "profiles", "resolved", "home"] });
    await waitFor(() => expect(within(checkSection).queryByText("Blocked")).not.toBeInTheDocument());

    fireEvent.click(within(checkSection).getByRole("button", { name: "Check" }));
    expect(await within(checkSection).findByText("Rewritten")).toBeInTheDocument();
    expect(within(checkSection).getByText(/Trial Bundle/i)).toBeInTheDocument();

    // Local .local decision preserves the edge-own-name routing caveat.
    fireEvent.change(input, { target: { value: "printer.local" } });
    fireEvent.click(within(checkSection).getByRole("button", { name: "Check" }));
    expect(await within(checkSection).findByText("Local answer")).toBeInTheDocument();
    expect(within(checkSection).getByText(/The edge answers its own name/i)).toBeInTheDocument();
  });
});
