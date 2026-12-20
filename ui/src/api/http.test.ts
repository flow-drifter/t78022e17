import { describe, expect, expectTypeOf, it, vi } from "vitest";
import { captureDownloads } from "@/test/downloads";
import { mockApi } from "@/test/mock-api";
import { client, download, isDownloadCancelled, request, unwrap } from "./http";
import type { HistoryEntry, IdentityInfo } from "./schema";
import { ApiError, errorMessage, isNotAvailable } from "./errors";
import { registerNotBuilt } from "@/test/registry";

describe("UI API client protections (core.md §12)", () => {
  it("sends X-Picket-UI: 1 and a JSON content type on every mutating request of the typed client", async () => {
    const { calls } = mockApi([{ method: "POST", path: "/profiles", status: 201, body: { id: "kids", warnings: [] } }]);
    await unwrap(client.POST("/api/ui/v1/profiles", { body: { id: "kids", name: "Kids" } }));
    const c = calls.at(-1)!;
    expect(c.method).toBe("POST");
    expect(c.headers.get("x-picket-ui")).toBe("1");
    expect(c.headers.get("content-type")).toMatch(/^application\/json/);
    expect(c.body).toEqual({ id: "kids", name: "Kids" });
  });

  it("gives a bodiless POST a JSON body, so core's JSON check passes", async () => {
    const { calls } = mockApi([{ method: "POST", path: "/feed-providers/hagezi/check", status: 202, body: { result: "started" } }]);
    await unwrap(client.POST("/api/ui/v1/feed-providers/{id}/check", { params: { path: { id: "hagezi" } } }));
    const c = calls.at(-1)!;
    expect(c.headers.get("x-picket-ui")).toBe("1");
    expect(c.headers.get("content-type")).toMatch(/^application\/json/);
    expect(c.body).toEqual({});
  });

  it("marks DELETE (with or without a body) and PUT through the plain request helper too", async () => {
    const { calls } = mockApi([
      { method: "DELETE", path: "/alerts", body: { deleted: 2 } },
      { method: "DELETE", path: "/profiles/kids", body: { id: "kids", warnings: [] } },
      { method: "PUT", path: "/settings", body: {} },
    ]);
    await request("DELETE", "/alerts", { body: { ids: [1, 2] } });
    await unwrap(client.DELETE("/api/ui/v1/profiles/{id}", { params: { path: { id: "kids" } } }));
    await request("PUT", "/settings", { body: { default_profile: null } });
    for (const c of calls) {
      expect(c.headers.get("x-picket-ui")).toBe("1");
      expect(c.headers.get("content-type")).toMatch(/^application\/json/);
    }
    expect(calls[0]!.body).toEqual({ ids: [1, 2] });
    expect(calls[2]!.body).toEqual({ default_profile: null });
  });

  it("doesn't add the mutation header to reads", async () => {
    const { calls } = mockApi();
    await unwrap(client.GET("/api/ui/v1/identity"));
    expect(calls[0]!.headers.get("x-picket-ui")).toBeNull();
  });

  it("preserves response types and passes cancellation through to fetch", async () => {
    const { fetchMock } = mockApi();
    const controller = new AbortController();
    const identity = await unwrap(client.GET("/api/ui/v1/identity", { signal: controller.signal }));
    expectTypeOf(identity).toEqualTypeOf<IdentityInfo>();
    expectTypeOf<HistoryEntry["detail"]>().toBeUnknown();
    const req = fetchMock.mock.calls[0]![0] as Request;
    expect(req.credentials).toBe("same-origin");
    expect(req.signal.aborted).toBe(false);
    controller.abort();
    expect(req.signal.aborted).toBe(true);
  });

  it("rejects a malformed JSON success instead of returning it as typed data", async () => {
    const { fetchMock } = mockApi();
    fetchMock.mockResolvedValueOnce(new Response("{not json", { status: 200 }));
    await expect(unwrap(client.GET("/api/ui/v1/identity"))).rejects.toMatchObject({ status: 0 });
  });

  it("encodes each path parameter once and keeps numeric segments separate", async () => {
    const { calls } = mockApi([{ method: "GET", path: /^\/feeds\//, body: {} }]);
    await unwrap(client.GET("/api/ui/v1/feeds/{id}/runs/{run}", { params: { path: { id: "a/../b?x{run}", run: 42 } } }));
    expect(calls[0]!.path).toBe("/feeds/a%2F..%2Fb%3Fx%7Brun%7D/runs/42");
  });
});

describe("error mapping", () => {
  it("maps core's error shape to an ApiError with code, message and field issues", async () => {
    const issues = [
      { severity: "error", entity: "profile", id: "Bad", field: "id", code: "bad_profile_id", message: "not a profile id" },
      { severity: "warning", entity: "profile", id: "Bad", field: null, code: "w", message: "a warning" },
    ];
    mockApi([{ method: "POST", path: "/profiles", status: 422, body: { error: { code: "validation", message: "refused", issues } } }]);
    const e: unknown = await unwrap(client.POST("/api/ui/v1/profiles", { body: { id: "Bad" } })).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApiError);
    if (!(e instanceof ApiError)) return;
    expect(e.status).toBe(422);
    expect(e.code).toBe("validation");
    expect(e.message).toBe("refused");
    expect(e.fieldErrors()).toEqual({ id: "not a profile id" });
    expect(errorMessage(e)).toBe("not a profile id; a warning");
  });

  it("maps a non-JSON error (e.g. a proxy page) to a status message, never its body", async () => {
    mockApi([{ method: "GET", path: "/identity", status: 502, body: "<html><script>alert(1)</script></html>" }]);
    const e = (await request("GET", "/identity").catch((x: unknown) => x)) as ApiError;
    expect(e).toBeInstanceOf(ApiError);
    expect(e.status).toBe(502);
    expect(e.message).not.toContain("<");
  });

  it("maps 401 and 429 (with Retry-After) to sign-in and back-off messages", async () => {
    mockApi([
      { method: "GET", path: "/identity", status: 401, body: "authentication required\n" },
      { method: "GET", path: "/settings", status: 429, body: "too many failed logins\n", headers: { "retry-after": "60" } },
    ]);
    const a = (await request("GET", "/identity").catch((x: unknown) => x)) as ApiError;
    expect(a.status).toBe(401);
    expect(a.message).toMatch(/sign in/i);
    const b = (await request("GET", "/settings").catch((x: unknown) => x)) as ApiError;
    expect(b.status).toBe(429);
    expect(b.retryAfter).toBe(60);
  });

  it("maps a network failure to status 0", async () => {
    const { fetchMock } = mockApi();
    fetchMock.mockRejectedValueOnce(new TypeError("Failed to fetch"));
    const e: unknown = await unwrap(client.GET("/api/ui/v1/identity")).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApiError);
    if (!(e instanceof ApiError)) return;
    expect(e.status).toBe(0);
  });

  it("maps an answer whose body never arrives whole to status 0, and reads a body that isn't JSON as null", async () => {
    const { fetchMock } = mockApi();
    const json = { status: 200, headers: { "content-type": "application/json" } };
    const cut = new ReadableStream({ start: (c) => c.error(new TypeError("terminated")) });
    fetchMock.mockResolvedValueOnce(new Response(cut, json));
    const e: unknown = await request("GET", "/instance/recovery").catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApiError);
    if (!(e instanceof ApiError)) return;
    expect(e.status).toBe(0);
    fetchMock.mockResolvedValueOnce(new Response("{not json", json));
    expect(await request("GET", "/identity")).toBeNull();
  });

  it("tells endpoints core doesn't serve yet from real 404s", async () => {
    registerNotBuilt({ endpoints: ["/future-endpoint"], series: ["future_series"] });
    mockApi([
      { method: "GET", path: "/reports/weekly", status: 501, body: { error: { code: "not_implemented", message: "not implemented yet: weekly reports" } } },
      { method: "GET", path: "/profiles/nope", status: 404, body: { error: { code: "not_found", message: 'no profile "nope"' } } },
      { method: "GET", path: "/metrics", status: 422, body: { error: { code: "invalid", message: 'unknown series "future_series"' } } },
      { method: "GET", path: "/logs", status: 404, body: { error: { code: "not_found", message: "no such UI API endpoint" } } },
    ]);
    const notBuilt: unknown = await request("GET", "/future-endpoint").catch((x: unknown) => x);
    // Core 826b4d6 serves logs: its 404 is a real error now, never "not available yet".
    const served: unknown = await request("GET", "/logs").catch((x: unknown) => x);
    const notImpl: unknown = await request("GET", "/reports/weekly").catch((x: unknown) => x);
    const missing: unknown = await request("GET", "/profiles/nope").catch((x: unknown) => x);
    const series: unknown = await request("GET", "/metrics", { query: { series: "future_series" } }).catch((x: unknown) => x);
    expect(isNotAvailable(notBuilt)).toBe(true);
    expect(isNotAvailable(notImpl)).toBe(true);
    expect(isNotAvailable(series)).toBe(true);
    expect(isNotAvailable(missing)).toBe(false);
    expect(isNotAvailable(served)).toBe(false);
  });

  it("suppresses late saves when download is aborted on both streaming and non-streaming responses (#1179)", async () => {
    const { fetchMock } = mockApi();
    const createUrlSpy = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:test");
    const revokeSpy = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
    try {
      // 1. Streaming response aborted mid-body never calls saveBlob.
      const ctrl1 = new AbortController();
      let enqueue!: (chunk: Uint8Array) => void;
      const stream = new ReadableStream<Uint8Array>({
        start(c) {
          enqueue = (chunk) => c.enqueue(chunk);
        },
      });
      fetchMock.mockResolvedValueOnce(
        new Response(stream, {
          status: 200,
          headers: {
            "content-type": "text/plain",
            "content-disposition": 'attachment; filename="core.txt"',
          },
        }),
      );
      const p1 = download("/diagnostics/core/export", {}, "fallback.txt", { signal: ctrl1.signal });
      await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
      enqueue(new TextEncoder().encode("part 1\n"));
      ctrl1.abort();
      const err1 = await p1.catch((e: unknown) => e);
      expect(isDownloadCancelled(err1, ctrl1.signal)).toBe(true);
      expect(err1).toMatchObject({ code: "aborted" });
      expect(createUrlSpy).not.toHaveBeenCalled();

      // 2. Non-streaming (!r.body) response aborted while reading blob never calls saveBlob.
      const ctrl2 = new AbortController();
      let resolveBlob!: (b: Blob) => void;
      const fakeResponse = {
        ok: true,
        status: 200,
        headers: new Headers({
          "content-type": "text/plain",
          "content-disposition": 'attachment; filename="core2.txt"',
        }),
        body: null,
        blob: () => new Promise<Blob>((resolve) => { resolveBlob = resolve; }),
      } as unknown as Response;
      fetchMock.mockResolvedValueOnce(fakeResponse);
      const p2 = download("/diagnostics/core/export", {}, "fallback.txt", { signal: ctrl2.signal });
      await vi.waitFor(() => expect(resolveBlob).toBeTypeOf("function"));
      ctrl2.abort();
      resolveBlob(new Blob(["late data"], { type: "text/plain" }));
      const err2 = await p2.catch((e: unknown) => e);
      expect(isDownloadCancelled(err2, ctrl2.signal)).toBe(true);
      expect(err2).toMatchObject({ code: "aborted" });
      expect(createUrlSpy).not.toHaveBeenCalled();

      // 3. Unaborted download invokes onSaved with filename and byte count.
      const onSaved = vi.fn();
      fetchMock.mockResolvedValueOnce(
        new Response("hello\n", {
          status: 200,
          headers: {
            "content-type": "text/plain",
            "content-disposition": 'attachment; filename="core-ok.txt"',
          },
        }),
      );
      await download("/diagnostics/core/export", {}, "fallback.txt", { onSaved });
      expect(onSaved).toHaveBeenCalledWith({ name: "core-ok.txt", bytes: 6 });
      expect(createUrlSpy).toHaveBeenCalledTimes(1);
    } finally {
      createUrlSpy.mockRestore();
      revokeSpy.mockRestore();
    }
  });
});

describe("download stream handling", () => {
  it("reports progress on delayed chunks and saves the complete archive once done", async () => {
    const saved = captureDownloads();
    const { fetchMock } = mockApi();
    let streamController: ReadableStreamDefaultController<Uint8Array<ArrayBuffer>> | null = null;
    const body = new ReadableStream<Uint8Array<ArrayBuffer>>({
      start(controller) {
        streamController = controller;
      },
    });
    fetchMock.mockResolvedValueOnce(
      new Response(body, {
        status: 200,
        headers: {
          "content-type": "application/zstd",
          "content-disposition": 'attachment; filename="picket-backup-inst-1.tar.zst"',
          "content-length": "8",
        },
      }),
    );

    const updates: Array<[number, number | null]> = [];
    const pending = download("/instance/backup", undefined, "fallback.tar.zst", {
      onProgress: (received, total) => updates.push([received, total]),
    });

    await vi.waitFor(() => expect(streamController).not.toBeNull());
    streamController!.enqueue(new Uint8Array([1, 2, 3, 4]));
    await vi.waitFor(() => expect(updates).toContainEqual([4, 8]));
    expect(saved).toHaveLength(0);

    streamController!.enqueue(new Uint8Array([5, 6, 7, 8]));
    streamController!.close();
    await pending;

    expect(updates.at(-1)).toEqual([8, 8]);
    expect(saved).toHaveLength(1);
    expect(saved[0]?.name).toBe("picket-backup-inst-1.tar.zst");
    expect(saved[0]?.blob.size).toBe(8);
  });

  it("rejects mid-stream errors with interrupted and never saves a partial file", async () => {
    const saved = captureDownloads();
    const { fetchMock } = mockApi();
    const broken = new ReadableStream<Uint8Array<ArrayBuffer>>({
      start(controller) {
        controller.enqueue(new Uint8Array([1, 2, 3]));
        controller.error(new TypeError("terminated"));
      },
    });
    fetchMock.mockResolvedValueOnce(
      new Response(broken, {
        status: 200,
        headers: { "content-type": "application/zstd" },
      }),
    );

    const err: unknown = await download("/instance/backup", undefined, "backup.tar.zst").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    if (err instanceof ApiError) {
      expect(err.code).toBe("interrupted");
      expect(err.message).toMatch(/interrupted before it finished/i);
    }
    expect(saved).toHaveLength(0);
  });

  it("rejects truncated responses shorter than Content-Length without saving", async () => {
    const saved = captureDownloads();
    const { fetchMock } = mockApi();
    const truncated = new ReadableStream<Uint8Array<ArrayBuffer>>({
      start(controller) {
        controller.enqueue(new Uint8Array([1, 2, 3, 4]));
        controller.close();
      },
    });
    fetchMock.mockResolvedValueOnce(
      new Response(truncated, {
        status: 200,
        headers: {
          "content-type": "application/zstd",
          "content-length": "10",
        },
      }),
    );

    const err: unknown = await download("/instance/backup", undefined, "backup.tar.zst").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    if (err instanceof ApiError) {
      expect(err.code).toBe("interrupted");
      expect(err.message).toMatch(/ended early/i);
    }
    expect(saved).toHaveLength(0);
  });

  it("throws aborted ApiError and saves nothing when explicitly cancelled mid-stream", async () => {
    const saved = captureDownloads();
    const { fetchMock } = mockApi();
    let streamController: ReadableStreamDefaultController<Uint8Array<ArrayBuffer>> | null = null;
    const slow = new ReadableStream<Uint8Array<ArrayBuffer>>({
      start(controller) {
        streamController = controller;
      },
    });
    fetchMock.mockResolvedValueOnce(
      new Response(slow, {
        status: 200,
        headers: { "content-type": "application/zstd" },
      }),
    );

    const abort = new AbortController();
    const pending = download("/instance/backup", undefined, "backup.tar.zst", { signal: abort.signal });
    await vi.waitFor(() => expect(streamController).not.toBeNull());
    streamController!.enqueue(new Uint8Array([1, 2]));
    abort.abort();

    const err: unknown = await pending.catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    if (err instanceof ApiError) expect(err.code).toBe("aborted");
    expect(saved).toHaveLength(0);
  });
});
