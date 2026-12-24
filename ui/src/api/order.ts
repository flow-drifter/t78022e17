// The page's order of status reads and the answers to its own requests. A view that asked for a job
// (Build now) checks the job's status only against a read sent after core answered the request: a
// read sent before it says nothing about that job. Times can't tell (a read sent before the answer
// can be answered after it), so each takes the next number here as it is sent or arrives.

let last = 0;

/** The next point in the page's order: later than every earlier one. */
export function nextOrder(): number {
  return ++last;
}

const sent = new WeakMap<object, number>();

/**
 * A status query's function that remembers when each read was sent, with the answer it gave. The
 * query must set `structuralSharing: false`, so its data is that answer itself (never an equal
 * earlier one) and `readOrder(data)` says when the data shown was read.
 */
export function ordered<T extends object>(fn: (signal: AbortSignal) => Promise<T>): (ctx: { signal: AbortSignal }) => Promise<T> {
  return async ({ signal }) => {
    const at = nextOrder();
    const v = await fn(signal);
    sent.set(v, at);
    return v;
  };
}

/** Marks a response object at the current point in the page's order (e.g. when a mutation answers). */
export function stampOrder<T extends object>(v: T): T {
  sent.set(v, nextOrder());
  return v;
}

/** When the read that answered `data` was sent (0: not an `ordered` read). */
export function readOrder(data: object | null | undefined): number {
  return data ? (sent.get(data) ?? 0) : 0;
}
