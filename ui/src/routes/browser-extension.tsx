import { PuzzleIcon } from "lucide-react";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** The browser extension that shows why a page was blocked. */
export const routes = [
  page("/browser-extension", () => import("@/pages/browser-extension"), "BrowserExtensionPage"),
];

export const nav: NavEntry[] = [{ group: "system", order: 20, to: "/browser-extension", label: "Browser extension", icon: PuzzleIcon }];
