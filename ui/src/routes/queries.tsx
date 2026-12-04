import { ScrollTextIcon, SearchCheckIcon } from "lucide-react";
import { parseCheckSearch } from "@/features/check/search";
import { parseQueriesSearch } from "@/features/queries/search";
import type { NavEntry } from "@/nav/types";
import { moved, page } from "./route";

/**
 * Queries: why did this happen? Check a name: what would today's lists say? (Bundle by bundle
 * until core's query preview, API-NEEDS A-16.)
 */
export const routes = [
  page("/queries", () => import("@/features/queries/query-log"), "QueryLogPage", parseQueriesSearch),
  page("/queries/$recordId", () => import("@/features/queries/query-log"), "QueryRecordPage"),
  page("/check", () => import("@/features/check/check-page"), "CheckNamePage", parseCheckSearch),
  // The old query log's address, with its parameter names (`window`, `client`, `qname`).
  moved("/query-log", ({ search }) => ({ to: "/queries", search: parseQueriesSearch(search) as Record<string, unknown> })),
];

export const nav: NavEntry[] = [
  { group: "investigate", order: 10, to: "/queries", label: "Queries", icon: ScrollTextIcon },
  { group: "investigate", order: 40, to: "/check", label: "Check a name", icon: SearchCheckIcon },
];
