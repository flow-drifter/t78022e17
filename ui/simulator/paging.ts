import { Refusal } from "./routes";

const encode = (text: string) => btoa(text).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
function decode(cursor: string): string {
  try {
    return atob(cursor.replaceAll("-", "+").replaceAll("_", "/"));
  } catch {
    throw new Refusal(400, "bad_request", "bad cursor");
  }
}

/**
 * One page of `items`. The cursor names the last item given, by `keyOf`, so an item added before the next
 * page is asked for doesn't shift it. Of the items after it, those that `keep` takes are given.
 */
export function pageOf<T>(
  items: readonly T[],
  q: { cursor?: string; limit?: string },
  keyOf: (item: T) => string | number,
  usual = 100,
  most = 500,
  keep: (item: T) => boolean = () => true,
): { items: T[]; next_cursor: string | null } {
  const limit = Number(q.limit ?? usual);
  if (!Number.isInteger(limit) || limit < 1 || limit > most) throw new Refusal(400, "bad_request", `limit: 1 to ${most}`);
  let start = 0;
  if (q.cursor !== undefined) {
    const last = decode(q.cursor);
    start = items.findIndex((x) => String(keyOf(x)) === last) + 1;
    if (start === 0) throw new Refusal(400, "bad_request", "bad cursor");
  }
  const rest = items.slice(start).filter(keep);
  const page = rest.slice(0, limit);
  const end = page.at(-1);
  return { items: page, next_cursor: end !== undefined && limit < rest.length ? encode(String(keyOf(end))) : null };
}
