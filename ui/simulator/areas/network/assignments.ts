// Which profile a network gives (`POST unifi/bindings`), with the refusals of Core.
import type { Core } from "../../core";
import { Refusal, type Schemas } from "../../routes";
import { NO_DEFAULT, type Binding, type Unifi } from "./unifi";

type Changes = Schemas["BindingChanges"];

const conflict = (code: string, message: string) => new Refusal(409, code, message);
const wrong = (message: string) => new Refusal(422, "invalid", message);

/** The one network the changes are for. Refused when its bindings are no longer those they started from. */
function scopeOf(unifi: Unifi, { base, upsert = [], delete: gone = [] }: Changes): { edge: string; object: string } {
  const changed = () => conflict("intent_changed", "this network's assignment changed since it was read: read it again and save on what it holds now");
  const kept = unifi.bindings.filter((b) => base[b.id] === b.profile);
  if (kept.length !== Object.keys(base).length) throw changed();
  const deleted = gone.map((id) => {
    const b = unifi.bindings.find((x) => x.id === id);
    if (!b) throw wrong(`delete: no binding "${id}"`);
    return b;
  });
  const networks = new Map([...upsert, ...kept, ...deleted].map(({ edge, object }) => [`${edge}/${object}`, { edge, object }]));
  const [scope] = networks.values();
  if (!scope || networks.size > 1) throw wrong("changes must target exactly one network on one edge");
  if (unifi.bindingsOf(scope.edge, scope.object).length !== kept.length) throw changed();
  return scope;
}

function checkNetwork(unifi: Unifi, u: Schemas["BindingBody"]) {
  const controller = unifi.controllers.get(u.edge);
  if (!controller) throw conflict("no_controller", `edge "${u.edge}" has no UniFi controller`);
  if (controller.generation !== u.generation) throw conflict("controller_changed", "Reload the inventory and check the object on the current controller.");
  if (unifi.readAt(u.edge) === undefined) throw conflict("no_snapshot", `no complete read of edge "${u.edge}"'s controller yet`);
  const network = unifi.network(u.edge, u.object);
  if (!network) throw conflict("object_missing", `edge "${u.edge}"'s controller has no network "${u.object}"`);
  if (network.disabled) throw conflict("network_disabled", `network "${u.object}" is disabled or a WAN: it serves no clients`);
  return network;
}

function checkProfile(core: Core, u: Schemas["BindingBody"], others: readonly Binding[]) {
  if (u.profile === NO_DEFAULT) {
    if (u.additional) throw wrong('profile: "none" cannot be an additional profile');
  } else if (!core.config.profiles.has(u.profile)) {
    throw wrong(`profile: no profile "${u.profile}"`);
  }
  if (others.some((b) => b.profile === u.profile || (!b.additional && !u.additional))) {
    throw conflict("binding_exists", "the network already has this profile, or a profile of its own");
  }
  if (u.additional && !others.some((b) => !b.additional && b.generation === u.generation)) {
    throw conflict("needs_network_profile", "an additional profile needs the network's own profile first");
  }
}

export function saveBindings(core: Core, changes: Changes): Schemas["BindingView"][] {
  const unifi = core.areas.network.unifi;
  const now = core.now();
  const { edge, object } = scopeOf(unifi, changes);
  const before = unifi.bindingsOf(edge, object);
  let after = before.filter((b) => !changes.delete?.includes(b.id));
  const saved: Binding[] = [];
  for (const u of changes.upsert ?? []) {
    const old = after.find((b) => b.id === u.id);
    if (u.id && !old) throw wrong(`upsert: no binding "${u.id}"`);
    const others = after.filter((b) => b !== old);
    const network = checkNetwork(unifi, u);
    checkProfile(core, u, others);
    const next: Binding = {
      id: old?.id ?? unifi.bindingId(), edge, object, generation: u.generation, profile: u.profile, additional: u.additional ?? false,
      nameAtBind: old?.nameAtBind ?? network.name, createdAt: old?.createdAt ?? now, updatedAt: now,
    };
    saved.push(next);
    after = [...others, next];
  }
  if (after.length > 0 && after.every((b) => b.additional) && before.some((b) => !b.additional)) {
    throw conflict("has_additional", "delete the network's additional profiles first");
  }
  const redirected = unifi.ownBinding(edge, object);
  if (redirected && !after.some((b) => !b.additional)) unifi.leaveRedirect(redirected);
  unifi.bindings = [...unifi.bindings.filter((b) => !before.includes(b)), ...after];
  unifi.changed(edge);
  return saved.map((b) => unifi.bindingView(b));
}
