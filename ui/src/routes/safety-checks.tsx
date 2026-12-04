import { ListChecksIcon } from "lucide-react";
import { parseSafetyChecksSearch } from "@/features/lists/search";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** Safety checks: block-list entries that are also on a reference list. */
export const routes = [
  // `?bundle=` is the reference bundle whose findings are open.
  page("/safety-checks", () => import("@/features/safety-checks/safety-checks-page"), "SafetyChecksPage", parseSafetyChecksSearch),
];

export const nav: NavEntry[] = [{ group: "lists", order: 40, to: "/safety-checks", label: "Safety checks", icon: ListChecksIcon }];
