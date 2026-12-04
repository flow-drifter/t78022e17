// Sends a configuration export to core for a restore (`PUT /config/export`), and knows whether
// the whole file had left the browser when the request failed. `fetch` does not say how much of
// an upload was sent; XMLHttpRequest does (`upload.onprogress`, `upload.onload`). Core starts a
// restore only once it has the whole document (config/export.rs: the body is spilled to disk
// first), so a request that failed before the last byte was sent changed nothing, and only a
// failure after that leaves the outcome open.
//
// One limit remains: a browser reports upload progress shortly after the bytes left, so a
// connection that breaks in the instant after the last byte can still read as "not sent whole".
// The page therefore lets core's `restore` event overrule that (backup.tsx); an operation id
// answered before the body is read would close the gap (API-NEEDS A-25).
import { ApiError, networkError, toApiError } from "@/api/errors";
import { buildUrl } from "@/api/http";
import type { RestoreResult } from "@/api/types";

const PATH = "/config/export";

/** A restore request that did not end with core's result: core's refusal, another answer, or none. */
export class RestoreFailure extends Error {
  constructor(
    /** The answer that came (core's refusal, a proxy's error), or status 0 when none did. */
    readonly error: ApiError,
    /** Whether the whole file had been sent by then. False: core cannot have started the restore. */
    readonly bodySent: boolean,
  ) {
    super(error.message);
  }
}

/**
 * Sends `file` as it is. Resolves with core's result; rejects with a `RestoreFailure`.
 * `onSent` is called once, when the last byte has been sent: from then on only core can tell
 * whether the restore ran.
 */
export function sendRestore(file: Blob, { onSent }: { onSent?: () => void } = {}): Promise<RestoreResult> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    let bodySent = false;
    const sent = () => {
      if (bodySent) return;
      bodySent = true;
      onSent?.();
    };
    const fail = (error: ApiError) => reject(new RestoreFailure(error, bodySent));
    xhr.open("PUT", buildUrl(PATH));
    // The protections every mutating request carries (api/http.ts `protectRequest`).
    xhr.setRequestHeader("Accept", "application/json");
    xhr.setRequestHeader("X-Picket-UI", "1");
    xhr.setRequestHeader("Content-Type", file.type || "application/json");
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && e.total > 0 && e.loaded >= e.total) sent();
    };
    xhr.upload.onload = sent;
    xhr.onerror = () => fail(networkError(new TypeError("network")));
    xhr.ontimeout = () => fail(networkError(new TypeError("timeout")));
    xhr.onabort = () => fail(networkError(new DOMException("The request was cancelled.", "AbortError")));
    xhr.onload = () => {
      let body: unknown;
      try {
        body = xhr.responseText ? JSON.parse(xhr.responseText) : null;
      } catch {
        body = null;
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(body as RestoreResult);
        return;
      }
      if (xhr.status < 200 || xhr.status > 599) {
        fail(networkError(new TypeError("network")));
        return;
      }
      const retry = xhr.getResponseHeader("Retry-After");
      fail(toApiError(new Response(null, { status: xhr.status, headers: retry ? { "Retry-After": retry } : undefined }), body, PATH));
    };
    xhr.send(file);
  });
}
