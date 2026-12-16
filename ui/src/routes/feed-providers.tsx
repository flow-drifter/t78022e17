import { DownloadCloudIcon } from "lucide-react";
import { useReviewCount } from "@/features/feed-providers/nav";
import { parseListFilterSearch, parseFeedProviderSearch, parseNewFeedProviderSearch } from "@/features/lists/search";
import { parsePresetsSearch } from "@/features/presets/search";
import type { NavEntry } from "@/nav/types";
import { page } from "./route";

/** Feed providers: where downloaded lists come from, and the review of what they find. */
export const routes = [
  page("/feed-providers", () => import("@/features/feed-providers/providers-page"), "FeedProvidersPage", (s) => ({ ...parseListFilterSearch(s), ...parsePresetsSearch(s) })),
  // Creation never shares a path position with an id: `/feed-providers/new` is the provider named "new".
  page("/new/feed-provider", () => import("@/features/feed-providers/new-provider"), "NewFeedProviderPage", parseNewFeedProviderSearch),
  // The tab, and the Files tab's view, folder and search.
  page("/feed-providers/$providerId", () => import("@/features/feed-providers/provider-page"), "FeedProviderPage", parseFeedProviderSearch),
];

export const nav: NavEntry[] = [{ group: "lists", order: 10, to: "/feed-providers", label: "Feed providers", icon: DownloadCloudIcon, owns: ["/new/feed-provider"], useCount: useReviewCount }];
