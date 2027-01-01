// Puts the simulated Core in the place of the network: the console's `fetch`, its event socket and its uploads.
// Nothing leaves the page.
import { API_BASE, saveBlob } from "../src/api/http";
import type { Core } from "./core";
import { bodyOf, type Dispatcher } from "./http";

/** As long as a local Core takes, so that the page shows its loading states. */
const ANSWER_MS = 40;
const SLOW_MS = 2_500;

const pause = (ms: number) => new Promise((done) => setTimeout(done, ms));

interface Network {
  core: Core;
  dispatcher: Dispatcher;
  /** Where the demo says that it lacks a route. */
  report: (error: unknown) => void;
}

/** Where a request or a link goes. Windows puts the drive before the paths that a page from disk asks for: "file:///C:/api/…". */
const addressOf = ({ url }: { url: string }) => new URL(url.replace(/^file:\/\/\/[a-z]:\//i, "file:///"));

async function send({ core, dispatcher, report }: Network, request: Request): Promise<Response> {
  const body = await bodyOf(request);
  await pause(core.faults.has("slow") ? SLOW_MS : ANSWER_MS);
  request.signal.throwIfAborted();
  if (core.faults.has("unreachable")) throw new TypeError("Failed to fetch");
  try {
    return dispatcher.answer(core, request.method, addressOf(request), body);
  } catch (error) {
    report(error);
    return Response.json({ error: { code: "demo", message: "The demo has no sample data for this." } }, { status: 501 });
  }
}

/** The socket that `GET /events` upgrades to: it opens, and gives the page Core's events. */
function socketOf({ core }: Network) {
  return class DemoSocket extends EventTarget implements Pick<WebSocket, "readyState" | "url" | "close" | "send"> {
    static readonly CONNECTING = 0;
    static readonly OPEN = 1;
    static readonly CLOSING = 2;
    static readonly CLOSED = 3;
    readonly url: string;
    readyState: WebSocket["readyState"] = DemoSocket.CONNECTING;
    onopen: (() => void) | null = null;
    onmessage: ((message: { data: string }) => void) | null = null;
    onclose: ((event?: CloseEvent) => void) | null = null;
    onerror: (() => void) | null = null;
    #stop = () => {};

    constructor(url: string | URL) {
      super();
      this.url = String(url);
      setTimeout(() => this.#open(), ANSWER_MS);
    }

    #open() {
      if (this.readyState !== DemoSocket.CONNECTING) return;
      if (core.faults.has("unreachable")) {
        this.close();
        return;
      }
      this.readyState = DemoSocket.OPEN;
      this.#stop = core.listen((event) => this.onmessage?.({ data: JSON.stringify(event) }));
      this.onopen?.();
    }

    send() {
      // The console only listens.
    }

    close() {
      if (this.readyState === DemoSocket.CLOSED) return;
      this.readyState = DemoSocket.CLOSED;
      this.#stop();
      this.onclose?.();
    }
  };
}

/** The `XMLHttpRequest` of an upload (src/api/http.ts `sendFile`), with its progress. */
function uploadOf(network: Network) {
  return class DemoUpload {
    readonly upload: { onprogress: ((event: { loaded: number }) => void) | null } = { onprogress: null };
    status = 0;
    responseText = "";
    onload: (() => void) | null = null;
    onerror: (() => void) | null = null;
    onabort: (() => void) | null = null;
    onloadend: (() => void) | null = null;
    readonly #abort = new AbortController();
    readonly #headers = new Headers();
    #method = "";
    #url = "";
    #type = "";

    open(method: string, url: string) {
      this.#method = method;
      this.#url = new URL(url, location.href).href;
    }

    setRequestHeader(name: string, value: string) {
      this.#headers.set(name, value);
    }

    getAllResponseHeaders() {
      return `content-type: ${this.#type}`;
    }

    abort() {
      this.#abort.abort();
    }

    send(file: Blob) {
      void this.#send(file).finally(() => this.onloadend?.());
    }

    async #send(file: Blob) {
      const { signal } = this.#abort;
      try {
        for (const part of [0.25, 0.5, 0.75, 1]) {
          await pause(150);
          signal.throwIfAborted();
          this.upload.onprogress?.({ loaded: Math.round(file.size * part) });
        }
        const answer = await send(network, new Request(this.#url, { method: this.#method, headers: this.#headers, body: file, signal }));
        this.status = answer.status;
        this.#type = answer.headers.get("Content-Type") ?? "";
        this.responseText = await answer.text();
        this.onload?.();
      } catch {
        if (signal.aborted) this.onabort?.();
        else this.onerror?.();
      }
    }
  };
}

/**
 * Files that Core serves at its downloads port: extensions, certificates and lists. Their links lead to another address,
 * where nothing answers or somebody else does, so a click saves a file that says so.
 */
function keepLinksHere(event: MouseEvent) {
  const link = event.target instanceof Element ? event.target.closest("a") : null;
  if (!link?.protocol.startsWith("http") || link.origin === location.origin) return;
  event.preventDefault();
  if (event.button > 1) return;
  const name = link.download || link.pathname.split("/").pop() || "download";
  saveBlob(new Blob([`This stands for ${name}. Only a real Picket Core has the file.\n`], { type: "text/plain" }), name);
}

/** A file that the browser downloads by itself (src/api/http.ts `saveUrl`). */
function downloadOf(network: Network) {
  return (event: MouseEvent) => {
    const link = event.target instanceof Element ? event.target.closest("a") : null;
    if (!link?.download || !addressOf({ url: link.href }).pathname.startsWith(`${API_BASE}/`)) return;
    event.preventDefault();
    void send(network, new Request(link.href)).then(async (answer) => {
      if (answer.ok) saveBlob(await answer.blob(), link.download);
    });
  };
}

/** Puts the simulated Core behind everything by which the page reaches the network. */
export function installNetwork(page: typeof globalThis, network: Network) {
  page.fetch = (input, init) => send(network, new Request(input, init));
  page.WebSocket = socketOf(network) as unknown as typeof WebSocket;
  page.XMLHttpRequest = uploadOf(network) as unknown as typeof XMLHttpRequest;
  page.addEventListener("click", downloadOf(network), { capture: true });
  for (const kind of ["click", "auxclick"] as const) page.addEventListener(kind, keepLinksHere, { capture: true });
}
