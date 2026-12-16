import { FileTextIcon } from "lucide-react";
import { parseFeedListSearch, parseFeedSearch, parseNewFeedSearch } from "@/features/lists/search";
import { parsePresetsSearch } from "@/features/presets/search";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** Feeds: one list of rules each, downloaded by a provider or written here. */
export const routes = [
  page("/feeds", () => import("@/features/feeds/feeds-page"), "FeedsPage", (s) => ({ ...parseFeedListSearch(s), ...parsePresetsSearch(s) })),
  // Creation never shares a path position with an id: `/feeds/new` is the feed named "new".
  page("/new/feed", () => import("@/features/feeds/new-feed"), "NewFeedPage", parseNewFeedSearch),
  // The tab, the update open beside the Updates list, and the range of the Advanced tab's charts.
  page("/feeds/$feedId", () => import("@/features/feeds/feed-page"), "FeedPage", parseFeedSearch),
];

export const nav: NavEntry[] = [{ group: "lists", order: 20, to: "/feeds", label: "Feeds", icon: FileTextIcon, owns: ["/new/feed"] }];
