// Every area of the UI: one line each, in no particular order (the sidebar orders by group and
// `order`). An area owns its `routes/<area>.tsx` and is the only one to edit it; adding an area
// adds an import, a line in `routes` and a line in `navEntries` here, and nothing in the shell or
// the router (DESIGN §5, §10).
import * as overview from "./overview";
import * as queries from "./queries";
import * as alerts from "./alerts";
import * as temporaryAllows from "./temporary-allows";
import * as devices from "./devices";
import * as profiles from "./profiles";
import * as feedProviders from "./feed-providers";
import * as feeds from "./feeds";
import * as bundles from "./bundles";
import * as safetyChecks from "./safety-checks";
import * as lookupProviders from "./lookup-providers";
import * as edges from "./edges";
import * as listeners from "./listeners";
import * as upstreams from "./upstreams";
import * as trustStores from "./trust-stores";
import * as networks from "./networks";
import * as lanCa from "./lan-ca";
import * as dnssec from "./dnssec";
import * as system from "./system";
import * as browserExtension from "./browser-extension";
import * as settings from "./settings";
import * as presets from "./presets";
import type { NavEntry } from "@/nav/types";

/** Spread one by one, so the router keeps each route's path, parameters and search as types. */
export const routes = [
  ...overview.routes,
  ...queries.routes,
  ...alerts.routes,
  ...temporaryAllows.routes,
  ...devices.routes,
  ...profiles.routes,
  ...feedProviders.routes,
  ...feeds.routes,
  ...bundles.routes,
  ...safetyChecks.routes,
  ...lookupProviders.routes,
  ...edges.routes,
  ...listeners.routes,
  ...upstreams.routes,
  ...trustStores.routes,
  ...networks.routes,
  ...lanCa.routes,
  ...dnssec.routes,
  ...system.routes,
  ...browserExtension.routes,
  ...settings.routes,
  ...presets.routes,
];

export const navEntries: NavEntry[] = [
  ...overview.nav,
  ...queries.nav,
  ...alerts.nav,
  ...temporaryAllows.nav,
  ...devices.nav,
  ...profiles.nav,
  ...feedProviders.nav,
  ...feeds.nav,
  ...bundles.nav,
  ...safetyChecks.nav,
  ...lookupProviders.nav,
  ...edges.nav,
  ...listeners.nav,
  ...upstreams.nav,
  ...trustStores.nav,
  ...networks.nav,
  ...lanCa.nav,
  ...dnssec.nav,
  ...system.nav,
  ...browserExtension.nav,
  ...settings.nav,
  ...presets.nav,
];
