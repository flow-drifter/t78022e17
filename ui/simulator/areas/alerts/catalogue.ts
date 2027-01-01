// The kinds of alert, as Core's catalogue describes them, with this installation's delays and disk.
import captured from "../../../src/test/fixtures/alert-kinds.json" with { type: "json" };
import { parseCoreDuration } from "../../../src/lib/duration";
import type { Core } from "../../core";
import type { Schemas } from "../../routes";

const GIB = 1024 ** 3;
/** The size of the disk that Core's data is on. */
export const CORE_DISK = 48 * GIB;

/** The captured level belongs to the disk of another Core. */
const levelOf = (kind: string, boundary: Schemas["AlertKindView"]["boundary"]) =>
  kind === "core_disk_low" && boundary ? { ...boundary, value: Math.max(2 * GIB, Math.floor(CORE_DISK / 10)) } : boundary;

export const alertKinds = (core: Core): Schemas["AlertKindView"][] => (captured as Schemas["AlertKindView"][]).map((k) => {
  const own = core.settings.alerts?.delays?.[k.kind];
  const effective_s = own === undefined ? null : parseCoreDuration(own);
  return { ...k, boundary: levelOf(k.kind, k.boundary), delay: effective_s === null ? k.delay : { ...k.delay, effective_s, overridden: true } };
});
