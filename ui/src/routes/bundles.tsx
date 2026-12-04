import { BoxesIcon } from "lucide-react";
import { parseBundleSearch, parseNewBundleSearch } from "@/features/lists/search";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** Bundles: what is blocked, allowed, scoped or referenced, built from feeds and rules. */
export const routes = [
  page("/bundles", () => import("@/features/bundles/bundles-page"), "BundlesPage"),
  // Creation never shares a path position with an id: `/bundles/new` is the bundle named "new".
  page("/new/bundle", () => import("@/features/bundles/bundle-page"), "NewBundlePage", parseNewBundleSearch),
  // The tab, and the range and edge of the Advanced tab's charts.
  page("/bundles/$bundleId", () => import("@/features/bundles/bundle-page"), "BundlePage", parseBundleSearch),
];

export const nav: NavEntry[] = [{ group: "lists", order: 30, to: "/bundles", label: "Bundles", icon: BoxesIcon, owns: ["/new/bundle"] }];
