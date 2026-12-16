import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Outlet, RouterProvider, createMemoryHistory, createRootRoute, createRoute, createRouter } from "@tanstack/react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { toApiError } from "@/api/errors";
import { session } from "@/api/session";
import * as pageModule from "@/lib/page";
import { mockApi, mutations, reply, type Call } from "@/test/mock-api";
import { areaOfKind } from "@/test/alerts";
import { renderApp } from "@/test/render";
import { FakeWebSocket } from "@/test/setup";
import { PageError, isStaleChunk } from "./route-states";

// The shell around every page (DESIGN §2, §3): the sidebar's figures, the connection to core,
// the sign-in over the page, what a page that cannot be shown says, and the tab's title.

const T = { timeout: 8000 };

afterEach(() => {
  session.set("ok");
  localStorage.clear();
});

/** core's `GET /session` (and `POST /session`) answer (web/session.rs `SessionView`). */
const SESSION = { user: "admin", provider: "local", created_at: "2026-11-24T01:00:00.000000Z", expires_at: "2026-11-24T13:00:00.000000Z", idle_timeout_s: 3600, id: "c2Vzc2lvbi1BLWlkLTAwMQ" };

const alert = (id: number) => ({ id, type: "operational", severity: "warning", state: "open", kind: "edge_offline", area: areaOfKind("edge_offline"), title: `Alert ${id}`, count: 1, first_seen: "2026-11-24T02:00:00.000000Z", last_seen: "2026-11-24T02:00:00.000000Z", details: {} });

describe("the sidebar's figures", () => {
  it("counts the open alerts in words, one or many", async () => {
    mockApi([{ path: "/alerts", body: { items: [alert(1)], next_cursor: null } }]);
    renderApp("/system");
    const nav = await screen.findByRole("navigation", { name: "Main" }, T);
    const badge = await within(nav).findByLabelText("1 open alert", undefined, T);
    expect(badge).toHaveTextContent("1");
    expect(badge).toHaveAttribute("data-slot", "nav-count");
  });

  it("shows a question mark, not nothing, when the open alerts cannot be read", async () => {
    mockApi([{ path: "/alerts", status: 500, body: { error: { code: "internal", message: "store unavailable" } } }]);
    renderApp("/system");
    const nav = await screen.findByRole("navigation", { name: "Main" }, T);
    expect(await within(nav).findByLabelText("Open alerts could not be read", undefined, T)).toHaveTextContent("?");
  });
});

describe("the connection to core", () => {
  it("says in words whether updates arrive, and is not the time range's Live", async () => {
    mockApi();
    renderApp("/system");
    const connecting = await screen.findByRole("status", { name: "Connecting to core for updates…" }, T);
    expect(connecting).toHaveTextContent("Connecting");
    act(() => FakeWebSocket.instances.at(-1)!.open());
    const open = await screen.findByRole("status", { name: "Connected to core: pages refresh as things change" }, T);
    expect(open).toHaveTextContent("Connected");
    expect(open).not.toHaveTextContent("Live");
    act(() => FakeWebSocket.instances.at(-1)!.onclose?.());
    expect(await screen.findByRole("status", { name: "Not connected to core: pages refresh on a timer until it reconnects" }, T)).toHaveTextContent("Reconnecting");
  });
});

describe("signing in", () => {
  it("asks for the password over the page when core says the session ended, and reads again after", async () => {
    const user = userEvent.setup();
    let signedIn = false;
    const ended = () => reply(401, { error: { code: "session_expired", message: "the session expired" } });
    const { calls } = mockApi([
      { path: "/alerts", refuses: true, body: () => (signedIn ? { items: [alert(1), alert(2)], next_cursor: null } : ended()) },
      { method: "GET", path: "/session", refuses: true, body: () => (signedIn ? SESSION : ended()) },
      {
        method: "POST",
        path: "/session",
        refuses: true,
        body: (c: Call) => {
          const b = c.body as { user: string; password: string };
          if (b.user !== "admin" || b.password !== "right") return reply(401, { error: { code: "invalid_credentials", message: "wrong user or password" } });
          signedIn = true;
          return SESSION;
        },
      },
      { method: "DELETE", path: "/session", refuses: true, body: () => reply(204, undefined) },
    ]);
    renderApp("/system");
    const dialog = await screen.findByRole("dialog", { name: "Your session ended" }, T);
    expect(dialog).toHaveTextContent("This page stays as it is, with anything you have not saved.");
    // The page behind is still there.
    expect(document.querySelector("main")).not.toBeNull();
    // It cannot be dismissed: nothing behind it can be read until core accepts a session.
    await user.keyboard("{Escape}");
    expect(screen.getByRole("dialog", { name: "Your session ended" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();

    const password = within(dialog).getByLabelText("Admin password");
    expect(within(dialog).getByRole("button", { name: "Sign in" })).toBeDisabled();
    await user.type(password, "wrong");
    await user.click(within(dialog).getByRole("button", { name: "Sign in" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("That password was not accepted.");
    expect(password).toHaveAccessibleDescription("That password was not accepted.");

    await user.clear(password);
    await user.type(password, "right");
    await user.click(within(dialog).getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["POST /session", "POST /session"]);
    // What failed is read again with the session.
    expect(await screen.findAllByLabelText("2 open alerts", undefined, T)).not.toHaveLength(0);

    // Signed in here, so signing out is offered; after it the password is asked for again.
    await user.click(await screen.findByRole("button", { name: "Sign out" }, T));
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
    expect(mutations(calls).at(-1)).toMatchObject({ method: "DELETE", path: "/session" });
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
  });

  it("asks core for the session once at startup: signing out is offered while it holds one", async () => {
    const { calls } = mockApi();
    renderApp("/system");
    expect(await screen.findByRole("button", { name: "Sign out" }, T)).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(calls.filter((c) => c.method === "GET" && c.path === "/session")).toHaveLength(1);
  });

  it("a browser without a session is asked for the password at once, and offered no sign-out", async () => {
    mockApi([{ method: "GET", path: "/session", refuses: true, body: () => reply(401, { error: { code: "unauthenticated", message: "sign in first" } }) }]);
    renderApp("/system");
    expect(await screen.findByRole("dialog", { name: "Sign in to Picket" }, T)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
  });

  it("a 401 that is not about the session, and a 403, do not ask for the password", () => {
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    toApiError(json(401, { error: { code: "invalid_credentials", message: "wrong user or password" } }), { error: { code: "invalid_credentials", message: "wrong user or password" } });
    expect(session.get()).toBe("ok");
    const refused = toApiError(new Response("", { status: 403 }), undefined);
    expect(refused.message).toBe("This sign-in is not allowed to do that.");
    expect(session.get()).toBe("ok");
    toApiError(json(401, { error: { code: "unauthenticated", message: "sign in" } }), { error: { code: "unauthenticated", message: "sign in" } });
    expect(session.get()).toBe("signed_out");
  });
});

function renderFailingPage(error: Error) {
  const root = createRootRoute({ component: () => <Outlet /> });
  const index = createRoute({
    getParentRoute: () => root,
    path: "/",
    component: () => {
      throw error;
    },
  });
  const router = createRouter({ routeTree: root.addChildren([index]), history: createMemoryHistory({ initialEntries: ["/"] }), defaultErrorComponent: PageError });
  return render(<RouterProvider router={router as never} />);
}

describe("a page that cannot be shown", () => {
  it("says a page whose code is gone after an update needs a reload, and offers it without doing it", async () => {
    const user = userEvent.setup();
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    const reload = vi.spyOn(pageModule.page, "reload").mockImplementation(() => undefined);
    renderFailingPage(new TypeError("Failed to fetch dynamically imported module: https://picket.example/assets/alerts-B1x.js"));
    const box = await screen.findByRole("alert", undefined, T);
    expect(within(box).getByRole("heading", { name: "This page needs a reload" })).toBeInTheDocument();
    expect(box).toHaveTextContent("Unsaved changes in this tab are lost by a reload.");
    // Not the raw error.
    expect(box).not.toHaveTextContent("dynamically imported module");
    expect(reload).not.toHaveBeenCalled();
    await user.click(within(box).getByRole("button", { name: "Reload" }));
    expect(reload).toHaveBeenCalledOnce();
  });

  it("says any other failure with its message, a retry and a way on", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    renderFailingPage(new Error("cannot read properties of undefined"));
    const box = await screen.findByRole("alert", undefined, T);
    expect(within(box).getByRole("heading", { name: "This page could not be shown" })).toBeInTheDocument();
    expect(box).toHaveTextContent("cannot read properties of undefined");
    expect(within(box).getByRole("button", { name: "Try again" })).toBeInTheDocument();
    expect(within(box).getByRole("link", { name: "Go to Overview" })).toHaveAttribute("href", "/");
  });

  it("tells a missing chunk from other errors", () => {
    expect(isStaleChunk(new TypeError("Failed to fetch dynamically imported module: /assets/x.js"))).toBe(true);
    expect(isStaleChunk(new Error("Importing a module script failed."))).toBe(true);
    expect(isStaleChunk(new Error("Unable to preload CSS for /assets/x.css"))).toBe(true);
    expect(isStaleChunk(new Error("x is not a function"))).toBe(false);
  });
});

describe("the tab's title", () => {
  it("names the page, and follows the page", async () => {
    mockApi();
    const { router } = renderApp("/queries");
    await waitFor(() => expect(document.title).toBe("Queries · Picket"), T);
    await act(() => router.navigate({ to: "/client-devices" }));
    await waitFor(() => expect(document.title).toBe("Client Devices · Picket"), T);
    // A page not rebuilt yet names itself too.
    await act(() => router.navigate({ to: "/alerts" }));
    await waitFor(() => expect(document.title).toBe("Alerts · Picket"), T);
  });
});
