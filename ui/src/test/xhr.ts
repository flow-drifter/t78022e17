// An XMLHttpRequest for tests: the request goes through the mocked `fetch` (test/mock-api.ts), so
// a route answers it and the contract checks it like any other, and the upload's events are the
// test's to steer: the page uses XMLHttpRequest where it must know how much of a body was sent
// (features/settings/restore-upload.ts).
import { vi } from "vitest";

type Progress = { lengthComputable: boolean; loaded: number; total: number };

/** How the requests sent from here on end. */
export type XhrMode =
  /** The body is sent whole, then the route's answer arrives. */
  | "answer"
  /** The connection breaks with half of the body sent: no request reaches the mock. */
  | "break-before-sent"
  /** The body is sent whole and the route runs, but its answer never arrives. */
  | "break-after-sent";

export class FakeXhr {
  static mode: XhrMode = "answer";
  /** Requests sent, in order. */
  static sent: { method: string; url: string }[] = [];

  upload: { onprogress: ((e: Progress) => void) | null; onload: (() => void) | null } = { onprogress: null, onload: null };
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  ontimeout: (() => void) | null = null;
  onabort: (() => void) | null = null;
  status = 0;
  responseText = "";
  private method = "GET";
  private url = "";
  private headers: Record<string, string> = {};
  private answered: Headers | null = null;

  open(method: string, url: string) {
    this.method = method;
    this.url = url;
  }
  setRequestHeader(name: string, value: string) {
    this.headers[name] = value;
  }
  getResponseHeader(name: string): string | null {
    return this.answered?.get(name) ?? null;
  }
  send(body: Blob) {
    const mode = FakeXhr.mode;
    FakeXhr.sent.push({ method: this.method, url: this.url });
    void (async () => {
      const text = await body.text();
      const total = body.size;
      if (mode === "break-before-sent") {
        this.upload.onprogress?.({ lengthComputable: true, loaded: Math.floor(total / 2), total });
        this.onerror?.();
        return;
      }
      this.upload.onprogress?.({ lengthComputable: true, loaded: total, total });
      this.upload.onload?.();
      let r: Response;
      try {
        r = await globalThis.fetch(new Request(this.url, { method: this.method, headers: this.headers, body: text }));
      } catch {
        this.onerror?.();
        return;
      }
      if (mode === "break-after-sent") {
        this.onerror?.();
        return;
      }
      this.status = r.status;
      this.answered = r.headers;
      this.responseText = await r.text();
      this.onload?.();
    })();
  }
}

/** Replaces XMLHttpRequest with `FakeXhr`, answering through the mocked fetch. */
export function fakeXhr(mode: XhrMode = "answer") {
  FakeXhr.mode = mode;
  FakeXhr.sent = [];
  vi.stubGlobal("XMLHttpRequest", FakeXhr);
}
