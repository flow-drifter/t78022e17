import { expect, test } from "vitest";
import { installNetwork } from "./browser";
import { Dispatcher } from "./http";
import { createCore, routes } from "./index";
import { START } from "./testing";
import { manualClock } from "./time";

test("a page opened from disk reaches the simulated Core, on Windows too, where its paths get the drive", async () => {
  const page = { addEventListener() {} } as unknown as typeof globalThis;
  const errors: unknown[] = [];
  installNetwork(page, {
    core: createCore({ sample: "basic", startedAt: START, clock: manualClock(START), faults: new Set() }),
    dispatcher: new Dispatcher(routes),
    report: (error) => errors.push(error),
  });
  for (const file of ["file:///home/me/Picket.html", "file:///C:/Users/me/Picket.html", "http://127.0.0.1:5173/feeds"]) {
    const answer = await page.fetch(new URL("/api/ui/v1/identity", file));
    expect(answer.status, file).toBe(200);
  }
  expect(errors).toEqual([]);
});

test("a file that Core serves at its API is the demo's own, also from a page on a drive of Windows", async () => {
  let click: ((event: MouseEvent) => void) | undefined;
  const page = {
    addEventListener(kind: string, listener: (event: MouseEvent) => void) {
      if (kind === "click") click ??= listener;
    },
  } as unknown as typeof globalThis;
  installNetwork(page, {
    core: createCore({ sample: "basic", startedAt: START, clock: manualClock(START), faults: new Set() }),
    dispatcher: new Dispatcher(routes),
    report: () => {},
  });
  for (const file of ["file:///home/me/Picket.html", "file:///C:/Users/me/Picket.html"]) {
    const link = document.createElement("a");
    link.href = new URL("/api/ui/v1/logs/export", file).href;
    link.download = "picket-queries.json";
    let kept = false;
    click?.({ target: link, preventDefault: () => (kept = true) } as unknown as MouseEvent);
    expect(kept, file).toBe(true);
  }
});
