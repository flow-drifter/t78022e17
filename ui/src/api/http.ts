import type { operations } from "./schema";
import { currentPageDataset } from "./dataset";
import { session } from "./session";
import { ApiError, networkError, toApiError } from "./errors";

export const API_BASE = "/api/ui/v1";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

export function isMutating(method: string): boolean {
  return !SAFE_METHODS.has(method.toUpperCase());
}

function protectHeaders(headers: Headers) {
  headers.set("X-Picket-UI", "1");
  const dataset = currentPageDataset();
  if (dataset !== null) headers.set("X-Picket-Dataset", dataset);
}

/**
 * The protections every mutating request needs (core.md §12): `X-Picket-UI: 1`, which forces a
 * CORS preflight that core never approves. A body says what it is: JSON
 * (`Content-Type: application/json`; POST and PUT without a body send `{}`), or a file as it is
 * (`text/plain` or `application/octet-stream`, the Blob's own type: `request`); each endpoint
 * takes its own, and core refuses another with `415`. The session cookie goes with every
 * same-origin request; core reads it, the page can't (HttpOnly: api/session.ts).
 */
export function protectRequest(request: Request): Request {
  request.headers.set("Accept", "application/json");
  if (!isMutating(request.method)) return request;
  protectHeaders(request.headers);
  if (request.method !== "DELETE" && request.body === null) {
    const headers = new Headers(request.headers);
    headers.set("Content-Type", "application/json");
    return new Request(request.url, {
      method: request.method,
      headers,
      body: "{}",
      signal: request.signal,
      credentials: "same-origin",
    });
  }
  if (!request.headers.has("Content-Type")) request.headers.set("Content-Type", "application/json");
  return request;
}

// The generated data type ties each verb and URL to its path, query and body.
// Only protectRequest supplies the UI and dataset headers.
type Operation = operations[keyof operations];
type Options<D extends Operation["data"]> = Pick<D, "body"> & { signal?: AbortSignal } &
  (D extends { path: unknown } | { query: unknown }
    ? { params: Pick<D, "path" | "query"> }
    : { params?: Pick<D, "path" | "query"> });

type Args<D extends Operation["data"]> = D extends { body: unknown } | { path: unknown } | { query: unknown }
  ? [options: Options<D>] : [options?: Options<D>];

type At<O, P> = Extract<O, { data: { url: P } }>;

function method<M extends Operation["method"]>(verb: M) {
  type Routes = Extract<Operation, { method: M }>;
  return async <P extends Routes["data"]["url"]>(template: P, ...[options]: Args<At<Routes, P>["data"]>) => {
    const { params, body, signal } = options ?? {};
    const values: Record<string, string | number> | undefined = params?.path;
    const path = template.slice(API_BASE.length).replace(/\{([^{}]+)\}/g, (_, key: string) => {
      const value = values?.[key];
      if (value === undefined) throw new Error(`Missing path parameter: ${key}`);
      return encodeURIComponent(value);
    });
    const response = await request<Response>(verb, path, { body, signal, query: params?.query, raw: true });
    try {
      const data = await readResponse(response);
      return { response, data: data as At<Routes, P>["response"] };
    } catch (error) {
      throw networkError(error);
    }
  };
}

export const client = { GET: method("GET"), POST: method("POST"), PUT: method("PUT"), DELETE: method("DELETE") };

/** Most callers need only the data. Password changes also verify the response status. */
async function readResponse(response: Response): Promise<unknown> {
  if (response.status === 204) return undefined;
  if (response.headers.get("Content-Type")?.split(";")[0] === "image/png") return response.blob();
  return response.json();
}

export async function unwrap<T>(call: Promise<{ data: T }>): Promise<T> {
  return (await call).data;
}

export type QueryValue = string | number | boolean | null | undefined;

export interface RequestOptions {
  query?: Record<string, QueryValue | QueryValue[]>;
  /**
   * A JSON value, or a Blob sent as it is with its own type: a file (`text/plain`,
   * `application/octet-stream`; api.md §7) or a JSON text (`application/json`, e.g. an export).
   */
  body?: unknown;
  signal?: AbortSignal;
  /** Return the raw Response (downloads); errors are still thrown. */
  raw?: boolean;
  headers?: Record<string, string>;
  /**
   * `false`: a 401 answering this request is the caller's outcome to handle, not news about the
   * page's session (a sign-out's: its failure stays with the sign-out). Default: core's session
   * codes ask for a sign-in (api/session.ts).
   */
  notesSession?: boolean;
}

/** A request URL: `undefined` and `null` leave a parameter out; `""` sends it empty. */
export function buildUrl(path: string, query?: RequestOptions["query"]): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(query ?? {})) {
    const values = Array.isArray(v) ? v : [v];
    for (const x of values) {
      if (x === undefined || x === null) continue;
      qs.append(k, String(x));
    }
  }
  const s = qs.toString();
  const search = s ? `?${s}` : "";
  return `${API_BASE}${path}${search}`;
}

async function readBody(r: Response): Promise<unknown> {
  const type = r.headers.get("content-type") ?? "";
  if (r.status === 204) return undefined;
  if (type.includes("json")) {
    // A body that never arrived whole throws (a lost answer); one that isn't JSON reads as null.
    const text = await r.text();
    try {
      return JSON.parse(text) as unknown;
    } catch {
      return null;
    }
  }
  return await r.text();
}

/**
 * A plain request for paths the generated client doesn't know yet (endpoints a later core
 * wave adds), downloads, and anything needing the raw response. Same protections and errors.
 */
export async function request<T = unknown>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = { ...opts.headers };
  const typed = Object.keys(headers).some((h) => h.toLowerCase() === "content-type");
  const init: RequestInit = { method, credentials: "same-origin", signal: opts.signal, headers };
  if (opts.body instanceof Blob) {
    init.body = opts.body;
    if (!typed) headers["Content-Type"] = opts.body.type || "application/octet-stream";
  } else if (opts.body !== undefined) {
    init.body = JSON.stringify(opts.body);
    if (!typed) headers["Content-Type"] = "application/json";
  }
  let req = new Request(buildUrl(path, opts.query), init);
  req = protectRequest(req);
  const mark = session.mark();
  let r: Response;
  try {
    r = await globalThis.fetch(req);
  } catch (e) {
    throw networkError(e);
  }
  if (!r.ok) {
    const body = await readBody(r).catch(() => null);
    throw toApiError(r, body, path.split("?")[0], opts.notesSession === false ? null : mark);
  }
  if (opts.raw) return r as unknown as T;
  // An answer whose body never arrived whole is a lost answer, as a fetch that failed is: what
  // core did is unknown.
  try {
    return (await readBody(r)) as T;
  } catch (e) {
    throw networkError(e);
  }
}

export interface SendFileOptions extends Pick<RequestOptions, "query" | "signal"> {
  /** What was sent of the file so far. */
  onProgress?: (sent: number, total: number) => void;
}

/** An answer of an `XMLHttpRequest` as `fetch` would give it. */
function answerOf(xhr: XMLHttpRequest): Response {
  const headers = new Headers();
  for (const line of xhr.getAllResponseHeaders().split("\r\n")) {
    const colon = line.indexOf(":");
    if (colon > 0) headers.append(line.slice(0, colon), line.slice(colon + 1).trim());
  }
  return new Response(xhr.status === 204 ? null : xhr.responseText, { status: xhr.status, headers });
}

/**
 * Sends a file as it is, with the protections and errors of `request`. It is an `XMLHttpRequest`, as
 * `fetch` doesn't say how much of a body was sent.
 */
export async function sendFile<T>(method: string, path: string, file: Blob, opts: SendFileOptions = {}): Promise<T> {
  const headers = new Headers({ Accept: "application/json", "Content-Type": "application/octet-stream" });
  protectHeaders(headers);
  const mark = session.mark();
  const r = await new Promise<Response>((resolve, reject) => {
    const cancelledError = () => new ApiError(0, "aborted", "The upload was cancelled.");
    if (opts.signal?.aborted) {
      reject(cancelledError());
      return;
    }
    const xhr = new XMLHttpRequest();
    const stop = () => xhr.abort();
    opts.signal?.addEventListener("abort", stop);
    xhr.open(method, buildUrl(path, opts.query));
    for (const [name, value] of headers) xhr.setRequestHeader(name, value);
    xhr.upload.onprogress = (e) => opts.onProgress?.(e.loaded, file.size);
    xhr.onload = () => resolve(answerOf(xhr));
    xhr.onerror = () => reject(networkError(undefined));
    xhr.onabort = () => reject(cancelledError());
    xhr.onloadend = () => opts.signal?.removeEventListener("abort", stop);
    xhr.send(file);
  });
  const body = await readBody(r).catch(() => null);
  if (!r.ok) throw toApiError(r, body, path, mark);
  return body as T;
}

export interface DownloadOptions {
  /** Cancels the download: the request, or the body while it arrives (which closes the connection). */
  signal?: AbortSignal;
  /** What has arrived of the body, and its Content-Length when the response gives one. */
  onProgress?: (received: number, total: number | null) => void;
  /** Called once the file has been handed to the browser for saving. */
  onSaved?: (info: { name: string; bytes: number }) => void;
}

export function isDownloadCancelled(error: unknown, signal?: AbortSignal): boolean {
  return (
    Boolean(signal?.aborted) ||
    (error instanceof DOMException && error.name === "AbortError") ||
    (error instanceof ApiError && error.code === "aborted")
  );
}

/** The file name of a Content-Disposition. `filename*` has the whole one, and `filename` only its ASCII characters. */
function dispositionName(header: string): string | undefined {
  const whole = /filename\*=UTF-8''([^";]+)/i.exec(header)?.[1];
  if (whole) return decodeURIComponent(whole);
  return /filename="?([^";]+)"?/i.exec(header)?.[1];
}

/** Downloads a response as a file, named from Content-Disposition when core gives one. */
export async function download(
  path: string,
  query?: RequestOptions["query"],
  fallbackName = "download",
  opts: DownloadOptions = {},
): Promise<void> {
  const r = await request<Response>("GET", path, { query, raw: true, signal: opts.signal });
  let blob: Blob;
  try {
    blob = await readBlob(r, opts);
  } catch (e) {
    if (isDownloadCancelled(e, opts.signal)) {
      throw new ApiError(0, "aborted", "The download was cancelled.");
    }
    if (e instanceof ApiError && e.code === "interrupted") {
      throw e;
    }
    throw downloadInterrupted(false);
  }
  if (opts.signal?.aborted) {
    throw new ApiError(0, "aborted", "The download was cancelled.");
  }
  const name = dispositionName(r.headers.get("content-disposition") ?? "") ?? fallbackName;
  saveBlob(blob, name);
  opts.onSaved?.({ name, bytes: blob.size });
}

/** Arrived body bytes gathered into one Blob part at a time (kept by the browser, off the script's heap). */
const GATHER_BYTES = 8 * 1024 * 1024;
/** Progress is reported at least once per this many bytes (or after the first chunk / interval), and at the end. */
const PROGRESS_BYTES = 1024 * 1024;
const PROGRESS_INTERVAL_MS = 150;

const cancelled = () => new DOMException("The download was cancelled.", "AbortError");

const downloadInterrupted = (truncated: boolean) =>
  new ApiError(
    0,
    "interrupted",
    truncated
      ? "The download ended early before all bytes arrived. No file was saved; try again."
      : "The download was interrupted before it finished. No file was saved; try again.",
  );

function responseContentLength(r: Response): number | null {
  if (!r.headers.has("content-length")) return null;
  const length = Number(r.headers.get("content-length") ?? "");
  return Number.isSafeInteger(length) && length >= 0 ? length : null;
}

function shouldReportProgress(received: number, reported: number, lastReportedAt: number, now: number): boolean {
  return (
    received > 0 &&
    (reported === 0 || received - reported >= PROGRESS_BYTES || now - lastReportedAt >= PROGRESS_INTERVAL_MS)
  );
}

async function readStreamParts(
  reader: ReadableStreamDefaultReader<Uint8Array<ArrayBuffer>>,
  total: number | null,
  { signal, onProgress }: DownloadOptions,
): Promise<{ parts: Blob[]; received: number }> {
  const parts: Blob[] = [];
  let pending: Uint8Array<ArrayBuffer>[] = [];
  let pendingBytes = 0;
  let received = 0;
  let reported = 0;
  let lastReportedAt = Date.now();
  onProgress?.(0, total);
  for (;;) {
    const { done, value } = await reader.read();
    // A cancelled body ends as if done: what arrived is incomplete.
    if (signal?.aborted) throw cancelled();
    if (done) break;
    pending.push(value);
    pendingBytes += value.byteLength;
    received += value.byteLength;
    if (pendingBytes >= GATHER_BYTES) {
      parts.push(new Blob(pending));
      pending = [];
      pendingBytes = 0;
    }
    const now = Date.now();
    if (shouldReportProgress(received, reported, lastReportedAt, now)) {
      reported = received;
      lastReportedAt = now;
      onProgress?.(received, total);
    }
  }
  if (pending.length) parts.push(new Blob(pending));
  return { parts, received };
}

/**
 * A response body as one Blob, read as it arrives so the page can show progress and stop it: a
 * cancel (`signal`) cancels the body, which closes the connection, so core ends its side (a
 * backup frees core's one backup slot when its stream ends, recovery/api.rs).
 */
async function readBlob(r: Response, { signal, onProgress }: DownloadOptions): Promise<Blob> {
  const type = r.headers.get("content-type") ?? "";
  const total = responseContentLength(r);
  const hasContentEncoding = Boolean(r.headers.get("content-encoding"));
  if (signal?.aborted) throw cancelled();
  if (!r.body) {
    const blob = await r.blob();
    if (signal?.aborted) throw cancelled();
    if (!hasContentEncoding && total !== null && blob.size < total) throw downloadInterrupted(true);
    onProgress?.(blob.size, total);
    return blob;
  }
  const reader = r.body.getReader();
  const stop = () => void reader.cancel().catch(() => undefined);
  if (signal?.aborted) stop();
  signal?.addEventListener("abort", stop);
  let result: { parts: Blob[]; received: number };
  try {
    result = await readStreamParts(reader, total, { signal, onProgress });
  } finally {
    signal?.removeEventListener("abort", stop);
    try {
      reader.releaseLock();
    } catch {
      // Ignore if the stream was cancelled mid-read.
    }
  }
  if (signal?.aborted) throw cancelled();
  if (!hasContentEncoding && total !== null && result.received < total) {
    throw downloadInterrupted(true);
  }
  onProgress?.(result.received, total);
  return new Blob(result.parts, { type });
}

export function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  saveLink(url, name);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Hands the download to the browser, which writes the file to disk as it arrives and shows its progress. For a
 * file too large for `download`, which gathers it in the page. The page doesn't learn how it ends, so check
 * before this that Core would answer.
 */
export function saveUrl(path: string, query: RequestOptions["query"], name: string) {
  saveLink(buildUrl(path, query), name);
}

function saveLink(href: string, name: string) {
  const a = document.createElement("a");
  a.href = href;
  // Only the file name part, so a name with slashes can't point anywhere else.
  a.download = name.split(/[\\/]/).pop() || "download";
  document.body.appendChild(a);
  a.click();
  a.remove();
}

export { ApiError } from "./errors";
