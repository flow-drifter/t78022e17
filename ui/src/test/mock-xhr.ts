import { act } from "@testing-library/react";
import { vi } from "vitest";

/** An upload that the page began. The test says how far it is, and when it is answered or breaks. */
export interface MockUpload {
  readonly method: string;
  readonly url: string;
  readonly headers: Headers;
  readonly file: File;
  readonly aborted: boolean;
  progress: (sent: number) => void;
  /** Answers it by `fetch`, so by the routes of `mockApi` and what they check. */
  answer: () => Promise<void>;
  /** The connection breaks. */
  breakOff: () => void;
}

/** Stands in for the `XMLHttpRequest` that `sendFile` uses, which jsdom would send for real. */
export function mockUploads(): MockUpload[] {
  const uploads: MockUpload[] = [];
  class FakeXhr {
    status = 0;
    responseText = "";
    upload: { onprogress?: (e: { loaded: number }) => void } = {};
    onload?: () => void;
    onerror?: () => void;
    onabort?: () => void;
    onloadend?: () => void;
    private target = { method: "", url: "" };
    private readonly headers = new Headers();
    private answered = new Headers();
    private aborted = false;
    open(method: string, url: string) {
      this.target = { method, url };
    }
    setRequestHeader(name: string, value: string) {
      this.headers.set(name, value);
    }
    getAllResponseHeaders() {
      return [...this.answered].map(([name, value]) => `${name}: ${value}\r\n`).join("");
    }
    abort() {
      this.aborted = true;
      this.onabort?.();
      this.onloadend?.();
    }
    send(file: File) {
      const { method, url } = this.target;
      const isAborted = () => this.aborted;
      uploads.push({
        method,
        url,
        headers: this.headers,
        file,
        get aborted() {
          return isAborted();
        },
        progress: (sent) => act(() => this.upload.onprogress?.({ loaded: sent })),
        answer: () =>
          act(async () => {
            const r = await fetch(new Request(new URL(url, window.location.origin), { method, headers: this.headers, body: "a program" }));
            this.status = r.status;
            this.answered = r.headers;
            this.responseText = await r.text();
            this.onload?.();
            this.onloadend?.();
          }),
        breakOff: () =>
          act(() => {
            this.onerror?.();
            this.onloadend?.();
          }),
      });
    }
  }
  vi.stubGlobal("XMLHttpRequest", FakeXhr);
  return uploads;
}
