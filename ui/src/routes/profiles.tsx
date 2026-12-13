import { parseInventorySearch } from "@/features/unifi/search";
import { ShieldCheckIcon } from "lucide-react";
import { parseNewProfileSearch, parseProfileSearch, parseTrialSearch } from "@/features/profiles/search";
import type { NavEntry } from "@/nav/types";
import { moved, page } from "./route";

/** Profiles: what a group of devices gets, and the trials that observe before enforcing. */
export const routes = [
  page("/profiles", () => import("@/features/profiles/profiles-page"), "ProfilesPage", parseInventorySearch),
  // Creation never shares a path position with an id: `/profiles/new` is the profile named "new".
  // `?from=` starts the new profile as a copy of another.
  page("/new/profile", () => import("@/features/profiles/profile-page"), "NewProfilePage", parseNewProfileSearch),
  page("/profiles/$profileId", () => import("@/features/profiles/profile-page"), "ProfilePage", parseProfileSearch),
  // A trial's results: the range and edge of an investigation page, and `?device=` for the device the reader came from.
  page("/profiles/$profileId/trials/$bundleId", () => import("@/features/profiles/trial-page"), "TrialPage", parseTrialSearch),
  moved("/profiles/$profileId/trial/$bundleId", ({ params }) => ({ to: "/profiles/$profileId/trials/$bundleId", params })),
];

export const nav: NavEntry[] = [{ group: "protect", order: 20, to: "/profiles", label: "Profiles", icon: ShieldCheckIcon, owns: ["/new/profile"] }];
