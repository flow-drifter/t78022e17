import { ApiError } from "@/api/errors";

/**
 * How long a Follow read may take, body included, before it fails. Follow waits for its reads
 * before it advances, so one that never finishes would freeze the view; a slow read may still
 * span several ticks.
 */
const FOLLOW_READ_LIMIT_MS = 30_000;

/**
 * A read issued while Follow is on: its signal also aborts once the read, body included, outlasts
 * FOLLOW_READ_LIMIT_MS, so it fails like any other refresh (the stale notice) and the next tick
 * can try again. The time counts from the request, never while a read waits to be sent.
 */
export async function followRead<T>(signal: AbortSignal, read: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  const stalled = new ApiError(0, "stalled", `Core did not finish answering within ${FOLLOW_READ_LIMIT_MS / 1000} seconds.`);
  const cancel = () => {
    controller.abort(signal.reason);
  };
  const timer = window.setTimeout(() => {
    controller.abort(stalled);
  }, FOLLOW_READ_LIMIT_MS);
  if (signal.aborted) cancel();
  else signal.addEventListener("abort", cancel, { once: true });
  try {
    return await read(controller.signal);
  } catch (e) {
    // However the read ended once stopped (a cancelled fetch, an error status whose body stalled),
    // the stall is what to report.
    throw controller.signal.reason === stalled ? stalled : e;
  } finally {
    window.clearTimeout(timer);
    signal.removeEventListener("abort", cancel);
  }
}
