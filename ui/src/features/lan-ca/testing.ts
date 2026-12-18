// What the LAN CA tests share: core's settings views in each state of a rotation, its captured
// answers and `lanca` events, the test's event socket, and the steps of a zones change. The
// views are captured with one edge whose DoT and DoH follow the rotation (test/core-w5.ts).
import { screen } from "@testing-library/react";
import type userEvent from "@testing-library/user-event";
import type { QueryClient, QueryKey } from "@tanstack/react-query";
import type { Call } from "@/test/mock-api";
import { W5, captured, capturedSettings } from "@/test/core-w5";
import { qk } from "@/api/queries";
import { ApiError } from "@/api/errors";
import type { SettingsView, UiEventFrame } from "@/api/types";

export const T = { timeout: 8000 };
export type Rec = Record<string, unknown>;
export const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
export const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface FakeSocket {
  open(): void;
  emit(data: unknown): void;
}
/** The UI's event socket (test/setup.ts), to open it and deliver frames. */
export const socket = () => {
  const ws = (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances.at(-1);
  if (!ws) throw new Error("No WebSocket instance created");
  return ws;
};

/** Before any zones change. */
export const FRESH = capturedSettings("/settings (fresh)");
/** After a change, an online edge still serving a certificate from the root before it (`other_root`). */
export const ROTATING = capturedSettings("/settings (rotating)");
/** The same, the edge offline: what it serves is not known. */
export const OFFLINE = capturedSettings("/settings (rotating, edge offline)");
/** After the edge re-issued: it serves a certificate from the current root. */
export const ROTATED = capturedSettings("/settings (rotated)");
export const UNSYNCED = capturedSettings("/settings (clock not synchronised)");

/** A captured answer's body, and its error message. */
export const bodyOf = (key: string) => captured(key).body;
export const messageOf = (key: string) => (bodyOf(key) as { error: { message: string } }).error.message;
/** A captured refusal as the error the API layer throws for it. */
export const apiError = (key: string) => {
  const b = bodyOf(key) as { error: { code: string; message: string } };
  return new ApiError(captured(key).status, b.error.code, b.error.message);
};

export const lancaEvents = W5.events.lanca as Extract<UiEventFrame, { type: "lanca" }>[];
export const lancaEvent = (event: string) => {
  const found = lancaEvents.find((f) => f.data.event === event);
  if (!found) throw new Error(`No captured lanca event ${event}`);
  return found;
};

/** A settings view with other web settings (`web.tls`, `web.names`). */
export const withWeb = (s: SettingsView, web: Rec): SettingsView => ({ ...s, settings: { ...s.settings, web: { ...s.settings.web, ...web } } });

/** The settings view the query client holds now. */
export const settingsNow = (qc: QueryClient) => qc.getQueryData<SettingsView>(qk.settings);

/** The keys of `keys` a query client marks stale. */
export const staleOf = (qc: QueryClient, keys: (readonly unknown[])[]) => keys.filter((k) => qc.getQueryCache().find({ queryKey: k, exact: true })?.state.isInvalidated).map((k) => k.join("/"));

/** The refresh intervals a mounted query's observers resolve to now (several views may share the settings). */
export function intervalsOf(qc: QueryClient, queryKey: QueryKey) {
  const query = qc.getQueryCache().find({ queryKey, exact: true });
  return (query?.observers ?? []).map((o) => {
    const v = (o.options as { refetchInterval?: unknown }).refetchInterval;
    return typeof v === "function" ? (v as (x: unknown) => unknown)(query) : v;
  });
}
export const polls = (qc: QueryClient, queryKey: QueryKey) => intervalsOf(qc, queryKey).filter((v) => typeof v === "number" && v > 0);

/** On the LAN CA page, adds `lan.example` and confirms the change. Gives the zones input. */
export async function rotate(user: ReturnType<typeof userEvent.setup>) {
  const zones = await screen.findByLabelText("Zones", undefined, T);
  await user.type(zones, "lan.example{Enter}");
  await user.click(screen.getByRole("button", { name: /Change zones/ }));
  await user.click(await screen.findByRole("button", { name: "Make a new root" }, T));
  return zones;
}

/** The active bootstrap service can differ from the saved configuration until restart. */
export const bootstrap = {
  method: "GET",
  path: "/identity",
  body: { ...(W5["/identity"] as object), services: { downloads: "https://core.example:8444", root: "https://core.example:8444", downloads_http: "http://downloads.example:8080", metrics: null } },
} as const;
