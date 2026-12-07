import type { Route } from "./mock-api";

/**
 * core's bundle build (compiler/mod.rs): `building` from the request until the build ends (a
 * running or waiting build, `busy`), then the status, time and attempt of the build that ended.
 * Build now answers the attempt when it took the request.
 */
export function buildCore(fixtures: Record<string, unknown>, opts: { endsAtOnce?: boolean } = {}) {
  const base = fixtures["/bundles/block-common/status"] as { stats?: Record<string, unknown> };
  const st = { building: false, built_at: "2026-11-23T10:40:34.925464Z", status: "ok", attempt: 1, stats: base.stats ?? {} };
  /** The build ends: a later attempt, which took 1.5 s. */
  const finish = () => {
    st.building = false;
    st.built_at = "2026-11-24T09:00:00.000000Z";
    st.attempt += 1;
    st.stats = { ...st.stats, duration_ms: 1500 };
  };
  const routes: Route[] = [
    {
      method: "POST",
      path: "/bundles/block-common/build",
      status: 202,
      body: () => {
        st.building = true;
        const attempt = st.attempt;
        // A build that ends before the answer reaches the page.
        if (opts.endsAtOnce) finish();
        return { bundle: "block-common", queued: true, attempt };
      },
    },
    { method: "GET", path: "/bundles/block-common/status", body: () => ({ ...(fixtures["/bundles/block-common/status"] as object), ...st }) },
  ];
  return { st, finish, routes };
}
