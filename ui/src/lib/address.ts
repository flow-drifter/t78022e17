// The console's address is the page's path. A file opened from disk can't have another path than its own, so there the
// address follows a "#".

const inFile = () => window.location.protocol === "file:";

/** The path and query of the page shown, and the part after a "#" that belongs to neither. */
export function pageAddress(): Pick<Location, "pathname" | "search" | "hash"> {
  if (!inFile()) return window.location;
  const [pathname = "", ...query] = window.location.hash.slice(1).split("?");
  return { pathname: pathname || "/", search: query.length > 0 ? `?${query.join("?")}` : "", hash: "" };
}

/** What a link to an address of the console, or a history entry for it, holds. */
export const hrefOf = (address: string) => (inFile() ? `#${address}` : address);
