import type { DemoPolicy } from "./inventory";
import { catalogPages, specs, type Area } from "./catalog";
import { ruleModes } from "./feed-policy";
import { edgeLabels } from "./edges";
import { hasTransport, presetsFor } from "./layers";
import { policy, type Data, type Page } from "./model";
import { settingCaption } from "./shared";
import { accessFields, corePorts } from "./administration";
import { settingsSections } from "./settings";

type Target = { id: string; name: string };
export const fieldPath = (name: string) => name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/-$/, "");
export type SettingHit = {
  page: Page;
  name: string;
  field: string;
  id?: string;
  targets?: Target[];
  aliases?: string;
};

// Group a setting once per editor. Only offer saved objects that have the setting.
export function settingIndex(data: Data) {
  const index = new Map<string, SettingHit>();
  function add(page: Page, item: Target | undefined, label: string, aliases = "", field = label, section?: string) {
    const key = page + "/" + label;
    const { text, unit } = settingCaption(label);
    const hit = index.get(key) ?? {
      page, name: text, field, aliases: unit ? label + " " + aliases : aliases, id: section, targets: item ? [] : undefined,
    };
    if (item) (hit.targets ??= []).push(item);
    index.set(key, hit);
  }
  for (const section of settingsSections) {
    for (const f of section.fields) {
      const hidden = section.id === "crosscheck" && f.key === "group" && !data.settings.settings.crosscheck?.enabled;
      add("settings", undefined, f.label, section.name + " " + (f.includes ?? ""), hidden ? "Cross-check unsigned answers" : f.label, section.id);
    }
  }
  add("ca", undefined, "Permitted zones");
  for (const label of accessFields) add("admin", undefined, label, label === "Encrypted DNS hostname" ? "DoH DoT" : "HTTPS");
  if (data.settings.settings.web?.tls === "file") {
    add("admin", undefined, "Certificate file");
    add("admin", undefined, "Private key file");
  }
  for (const [, label] of corePorts) add("admin", undefined, label, "Core ports");
  for (const label of ["Current password", "New password", "Idle timeout (minutes)", "Maximum session (minutes)"])
    add("admin", undefined, label);
  for (const p of data.profiles) {
    for (const label of ["DNS name", "Colour", "Allow bundles", "Block bundles", "Trial bundles", "Upstream group", "Query log",
      "Before answering", "After answering", "Block response", "Blocked reply lifetime (seconds)", "Temporary allows",
      "Answer lifetime (seconds)", "Answer checks", "Private reverse lookups", "Feed categories", "Alert providers"])
      add("profiles", p, label);
    if (data.zones.length) add("profiles", p, "Forward zones");
    if (p.block_response?.type === "custom_ip") {
      add("profiles", p, "IPv4 address");
      add("profiles", p, "IPv6 address");
    }
  }
  for (const f of data.feeds) {
    add("feeds", f, "Category");
    add("feeds", f, "Enabled");
    if (f.format === "plain") add("feeds", f, "Include subdomains");
    if (!f.provider) continue;
    add("feeds", f, "Change limit (%)", "Update thresholds Update gates");
    add("feeds", f, "Confirmation delay");
    const { available, modes, types } = ruleModes(f.format, f.modes);
    for (const key of available) {
      add("feeds", f, types[key] + " rules", key === "dns" ? "Rule handling" : "");
      if (modes[key]?.mode === "aggregate") add("feeds", f, "Expire missing " + types[key] + " rules after");
    }
  }
  for (const b of data.bundles) {
    add("bundles", b, "Source feeds");
    if (b.purpose === "allow" || b.purpose === "block") add("bundles", b, "Memory cap (MiB)");
    if (b.feeds?.length && b.purpose !== "ids") {
      add("bundles", b, "Rule types");
      if (b.purpose === "block") add("bundles", b, "Storage");
    }
  }
  for (const page of ["clients", "unifi"] as const) {
    for (const d of data[page]) {
      if ("standalone" in d || !data.active(d.edge) || policy(d)?.refusal === "pending_adoption") continue;
      add(page, d, "Default profile", "DNS profile Ordinary DNS DoH DoT");
      if (d.profiles.length <= 1) add(page, d, "Additional profiles", "DoH DoT");
    }
  }
  for (const e of data.edges) {
    for (const label of ["Edge name", "UniFi controller", ...edgeLabels])
      add("unifi", { id: e.gatewayId, name: e.name }, label);
  }
  for (const n of data.networks) {
    if (!data.active(n.edge)) continue;
    add("networks", n, "Default profile", "Network default Network profile DNS profile DoH DoT");
    if (n.bindings.some((b) => !b.additional && ["active", "controller_changed"].includes(b.state)))
      add("networks", n, "Additional profiles", "DoH DoT");
    const rule = data.policies.find((p) => p.network === n.id && p.edge === n.edge);
    if (!rule?.editable) continue;
    add("networks", n, "IPv6 DNS");
    add("networks", n, "Destination firewall");
    const { destination, firewall } = rule.policy as DemoPolicy;
    if (!destination || destination === "off") continue;
    add("networks", n, "Allow addresses from DNS answers");
    if (firewall?.add_entries === false) continue;
    add("networks", n, "Allow access for");
    if (destination === "enforce") {
      add("networks", n, "Confirm access before answering");
      if (!firewall?.confirm_before_answer) add("networks", n, "When the set is full");
    }
  }
  for (const page of Object.keys(catalogPages) as Area[]) {
    for (const item of data[page]) {
      if (item.owner) continue;
      const v = item.values;
      const preset = item.intent?.preset ?? v.preset;
      if (presetsFor(page, v).length) add(page, item, "Preset");
      if (preset && (page === "upstreams" || page === "groups")) {
        if (hasTransport(page, preset)) add(page, item, "Preset transport");
        if (preset === "nextdns") add(page, item, "NextDNS configuration ID");
        add(page, item, page === "groups" ? "Preset servers" : "Address slot");
      }
      if (page === "lookups" && v.module === "dns") add(page, item, "Verdict rules", "", "Order and conditions");
      for (const f of specs[page].fields) {
        if (["kind", "module", "cron"].includes(f.key) || (f.when && !f.when(v))) continue;
        const label = f.key === "members" && preset ? "Servers outside the preset"
          : v.kind === "UniFi" && f.type === "secret" ? "API key" : f.label;
        add(page, item, label, f.key === "trigger" || f.key === "schedule" ? "cron" : "");
      }
    }
  }
  return [...index.values()];
}

// Use the editor's accessible names for both native controls and composite fields.
export function revealSetting(root: Element, field: string) {
  const name = CSS.escape(field);
  const group = root.querySelector<HTMLElement>(`[aria-label="${name}"], [role=group][aria-label^="${name} · "]`);
  const label = [...root.querySelectorAll("label")].find((l) => l.firstChild?.textContent?.trim() === field);
  const controls = "input:not([type=hidden]),textarea,button:not(.setting-help)";
  const control = group?.matches(controls) ? group : group?.querySelector<HTMLElement>(controls) ?? label?.control;
  if (!control) return false;
  for (let el = control.parentElement; el; el = el.parentElement) {
    if (el instanceof HTMLDetailsElement) el.open = true;
  }
  control.focus({ preventScroll: true });
  control.scrollIntoView({ block: "center" });
  control.animate([{ outline: "2px solid var(--blue)", outlineOffset: "3px" }, { outlineColor: "transparent" }], 1800);
  return true;
}
