import { useMemo, useState } from "react";
import { Network, Router, ShieldCheck, X } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { StaleSettings, useSaveSettings, useSettings } from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import {
  useControllerStatus,
  useDismissNatCleanup,
  usePreviewBindings,
  useSaveBindings,
  useSaveNetworkPolicy,
  useUnifiBindings,
  useUnifiNetworkPolicies,
  useUnifiNetworks,
} from "@/api/queries/unifi";
import type {
  BindingChanges,
  BindingView,
  NetworkPolicy,
  NetworkView,
  PolicyRow,
  PreviewView,
  ProfileDef,
} from "@/api/types";
import { assignmentReason } from "@/features/unifi/reasons";
import { escapeControl } from "@/lib/text";
import {
  Choice,
  FactList,
  Identity,
  InlineEdit,
  LinkRow,
  ListSearch,
  Note,
  Panels,
  Section,
  SettingInput,
  State,
  Toggle,
  type FactRow,
} from "../../console/primitives";
import { fmt, lowerLabel, pages, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { timestamp } from "../../console/time";
import { useLiveSession } from "./provider";
import { liveListCount, shouldSelectLiveRow } from "./helpers";
import { mapWriteError } from "./write-feedback";

const NONE_PROFILE = "none";

export function encodeNetworkKey(edge: string, networkId: string): string {
  return `${edge}:${networkId}`;
}

export function decodeNetworkKey(raw: string): { edge: string; networkId: string } | null {
  const sep = raw.indexOf(":");
  if (sep <= 0 || sep === raw.length - 1) return null;
  return { edge: raw.slice(0, sep), networkId: raw.slice(sep + 1) };
}

function primaryBindingOf(bindings: BindingView[], edge: string, networkId: string): BindingView | undefined {
  return bindings.find((b) => b.edge === edge && b.object === networkId && !b.additional);
}

function additionalBindingsOf(bindings: BindingView[], edge: string, networkId: string): BindingView[] {
  return bindings.filter((b) => b.edge === edge && b.object === networkId && b.additional);
}

function natSummaryBadge(policyRow: PolicyRow | undefined): { label: string; tone: string } {
  if (!policyRow) return { label: "—", tone: "gray" };
  if (policyRow.nat.some((n) => n.state === "failed" || n.state === "conflict")) {
    return { label: "Failed", tone: "red" };
  }
  if (policyRow.nat.some((n) => n.state === "cleanup_pending")) {
    return { label: "Cleanup pending", tone: "amber" };
  }
  if (policyRow.nat.length > 0 && policyRow.nat.every((n) => n.state === "verified")) {
    return { label: "Verified", tone: "green" };
  }
  if (policyRow.redirect) return { label: "Pending", tone: "amber" };
  return { label: "Off", tone: "gray" };
}

function profileName(profiles: ProfileDef[], id: string | undefined): string {
  if (!id) return "Unmanaged";
  if (id === NONE_PROFILE) return "None";
  return escapeControl(profiles.find((p) => p.id === id)?.name || id);
}

export function LiveNetworksPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  onSearchChange,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
}>) {
  const networksQuery = useUnifiNetworks();
  const bindingsQuery = useUnifiBindings();
  const policiesQuery = useUnifiNetworkPolicies();
  const edgesQuery = useEdges();
  const profilesQuery = useEntities("profiles");

  const networks = useMemo(() => networksQuery.data ?? [], [networksQuery.data]);
  const bindings = useMemo(() => bindingsQuery.data ?? [], [bindingsQuery.data]);
  const policies = useMemo(() => policiesQuery.data ?? [], [policiesQuery.data]);
  const profiles = profilesQuery.data ?? [];
  const edgeNames = useMemo(
    () => new Map((edgesQuery.data ?? []).map((e) => [e.id ?? "", e.name || e.id || ""])),
    [edgesQuery.data],
  );
  const policyMap = useMemo(
    () => new Map(policies.map((p) => [encodeNetworkKey(p.edge, p.network), p])),
    [policies],
  );

  const needle = search.trim().toLowerCase();
  const visible = useMemo(
    () =>
      networks.filter((n) => {
        if (!needle) return true;
        const nid = n.id ?? "";
        const primary = primaryBindingOf(bindings, n.edge, nid);
        return [
          n.name,
          nid,
          n.vlan != null ? `vlan ${n.vlan}` : "",
          edgeNames.get(n.edge),
          primary?.profile,
          ...(n.subnets ?? []),
        ]
          .filter((v): v is string => typeof v === "string")
          .some((v) => v.toLowerCase().includes(needle));
      }),
    [networks, bindings, edgeNames, needle],
  );

  return (
    <>
      <div className="log-tools">
        <ListSearch
          label={"Search " + lowerLabel(pages.networks)}
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
      </div>

      {networksQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load networks">
            <p>{errorMessage(networksQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void networksQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      {!networksQuery.error && bindingsQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="warning" title="Could not load network assignments">
            <p>{errorMessage(bindingsQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void bindingsQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}

      <div className="grid-scroll">
        <table aria-label="Networks" className="grid networks">
          <thead>
            <tr>
              <th>Network</th>
              <th>Gateway</th>
              <th>Default profile</th>
              <th>IPv6 DNS</th>
              <th>Firewall</th>
              <th>Redirect</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((n) => {
              const nid = n.id ?? "";
              const key = encodeNetworkKey(n.edge, nid);
              const primary = primaryBindingOf(bindings, n.edge, nid);
              const pol = policyMap.get(key);
              const natBadge = natSummaryBadge(pol);
              return (
                <tr
                  key={key}
                  aria-selected={selectedId === key || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(key);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(key)}>
                      <Network size={16} />
                      <span>
                        {escapeControl(n.name || nid)}
                        {n.vlan != null ? ` · VLAN ${n.vlan}` : ""}
                      </span>
                    </a>
                  </td>
                  <td>{escapeControl(edgeNames.get(n.edge) || n.edge)}</td>
                  <td>
                    {bindingsQuery.isPending || bindingsQuery.error ? "—" : profileName(profiles, primary?.profile)}
                    {!bindingsQuery.isPending && !bindingsQuery.error && primary && primary.state !== "active" && (
                      <>
                        {" "}
                        <State tone="amber">{escapeControl(primary.state)}</State>
                      </>
                    )}
                  </td>
                  <td>{escapeControl(pol?.policy.ipv6 ?? "reject")}</td>
                  <td>{escapeControl(pol?.policy.destination ?? "off")}</td>
                  <td>
                    <State tone={natBadge.tone}>{natBadge.label}</State>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {networksQuery.isPending && <p className="log-empty">Loading networks…</p>}
        {!networksQuery.isPending && !networksQuery.error && visible.length === 0 && (
          <p className="log-empty">
            {networks.length === 0
              ? "No UniFi networks reported yet. Connect a UniFi controller on a gateway."
              : "No matching networks."}
          </p>
        )}
      </div>
      <footer className="live-pager">
        <output>{liveListCount(visible.length, networks.length, "network", "networks")}</output>
      </footer>
    </>
  );
}

function buildBindingChanges({
  edge,
  networkId,
  generation,
  primary,
  existingAdditional,
  draftPrimary,
  draftAdditional,
}: {
  edge: string;
  networkId: string;
  generation: string;
  primary: BindingView | undefined;
  existingAdditional: BindingView[];
  draftPrimary: string;
  draftAdditional: string[];
}): BindingChanges {
  const upsert: BindingChanges["upsert"] = [];
  const del: string[] = [];

  if (!draftPrimary) {
    // Unmanaged: delete all additional bindings first, then the primary binding.
    for (const b of existingAdditional) del.push(b.id);
    if (primary) del.push(primary.id);
    return { upsert, delete: del };
  }

  if (primary?.profile !== draftPrimary || primary.state === "controller_changed") {
    upsert.push({
      id: primary?.id ?? null,
      generation,
      edge,
      object: networkId,
      profile: draftPrimary,
      additional: false,
    });
  }

  const desiredSet = new Set(draftAdditional.filter((p) => p !== draftPrimary && p !== NONE_PROFILE));
  for (const b of existingAdditional) {
    if (!desiredSet.has(b.profile)) del.push(b.id);
    else if (b.state === "controller_changed") {
      upsert.push({
        id: b.id,
        generation,
        edge,
        object: networkId,
        profile: b.profile,
        additional: true,
      });
    }
  }
  const existingSet = new Set(existingAdditional.map((b) => b.profile));
  for (const pid of desiredSet) {
    if (!existingSet.has(pid)) {
      upsert.push({
        id: null,
        generation,
        edge,
        object: networkId,
        profile: pid,
        additional: true,
      });
    }
  }
  return { upsert, delete: del };
}

function NetworkAssignmentEditor({
  network,
  primary,
  existingAdditional,
  profiles,
}: Readonly<{
  network: NetworkView;
  primary: BindingView | undefined;
  existingAdditional: BindingView[];
  profiles: ProfileDef[];
}>) {
  const { notify } = useLiveSession();
  const previewMutation = usePreviewBindings();
  const saveMutation = useSaveBindings();

  const savedPrimary = primary?.profile ?? "";
  const savedAdditional = useMemo(
    () => existingAdditional.map((b) => b.profile).toSorted((a, b) => a.localeCompare(b)),
    [existingAdditional],
  );
  const [draft, setDraft] = useState<{ primary: string; additional: string[] } | null>(null);
  const [preview, setPreview] = useState<PreviewView | null>(null);
  const [error, setError] = useState("");
  const [staleMessage, setStaleMessage] = useState("");

  const draftPrimary = draft?.primary ?? savedPrimary;
  const draftAdditional = draft?.additional ?? savedAdditional;

  const needsReconfirm =
    primary?.state === "controller_changed" ||
    existingAdditional.some((b) => b.state === "controller_changed");
  const dirty =
    draftPrimary !== savedPrimary ||
    JSON.stringify(draftAdditional.toSorted((a, b) => a.localeCompare(b))) !== JSON.stringify(savedAdditional) ||
    needsReconfirm;

  const changes = useMemo(
    () =>
      buildBindingChanges({
        edge: network.edge,
        networkId: network.id ?? "",
        generation: network.generation,
        primary,
        existingAdditional,
        draftPrimary,
        draftAdditional,
      }),
    [network.edge, network.id, network.generation, primary, existingAdditional, draftPrimary, draftAdditional],
  );

  const hasChanges = (changes.upsert?.length ?? 0) > 0 || (changes.delete?.length ?? 0) > 0;
  const previewToken = preview?.edges.find((e) => e.edge === network.edge)?.token;
  const previewChanges = preview?.edges.find((e) => e.edge === network.edge)?.changes ?? [];

  async function runPreview() {
    setError("");
    setStaleMessage("");
    try {
      const res = await previewMutation.mutateAsync(changes);
      setPreview(res);
    } catch (e) {
      setPreview(null);
      setError(mapWriteError(e).message);
    }
  }

  async function applyReviewed() {
    if (!previewToken) return;
    setError("");
    setStaleMessage("");
    try {
      await saveMutation.mutateAsync({ token: previewToken, body: changes });
      setDraft(null);
      setPreview(null);
      notify("Network assignment saved");
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && e.code === "snapshot_changed") {
        // Keep the draft intact and require a fresh preview against the updated inventory/bindings.
        setPreview(null);
        setStaleMessage(
          "Inventory or assignments changed since this preview. Review a fresh preview before saving; your draft was kept.",
        );
        return;
      }
      setError(mapWriteError(e).message);
    }
  }

  const profileOptions = [
    { value: "", label: "Unmanaged (leave DNS to UniFi)" },
    { value: NONE_PROFILE, label: "None (refuse ordinary DNS, keep interception)" },
    ...profiles
      .filter((p) => p.id && p.id !== NONE_PROFILE)
      .map((p) => ({ value: p.id as string, label: p.name || (p.id as string) })),
  ];

  return (
    <Section title="Network profile assignment">
      <p>
        Scoped to this network on one gateway. Preview the affected devices first, then apply using the reviewed token.
      </p>
      {staleMessage && (
        <div role="alert">
          <Note severity="warning" title="Preview out of date">
            <p>{staleMessage}</p>
          </Note>
        </div>
      )}
      {error && (
        <div role="alert">
          <Note severity="warning" title="Assignment failed">
            <p>{error}</p>
          </Note>
        </div>
      )}

      <div className="field">
        Default profile
        <Choice
          label="Default profile"
          value={draftPrimary}
          options={profileOptions}
          onChange={(v) => {
            setDraft({ primary: v, additional: v ? draftAdditional : [] });
            setPreview(null);
            setStaleMessage("");
          }}
        />
      </div>

      {draftPrimary && (
        <fieldset className="field">
          <legend>Additional profiles (named DoH / DoT)</legend>
          {profiles
            .filter((p) => p.id && p.id !== NONE_PROFILE && p.id !== draftPrimary)
            .map((p) => {
              const pid = p.id as string;
              const checked = draftAdditional.includes(pid);
              return (
                <label key={pid} className="row">
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={(e) => {
                      setDraft({
                        primary: draftPrimary,
                        additional: e.target.checked
                          ? [...draftAdditional, pid]
                          : draftAdditional.filter((x) => x !== pid),
                      });
                      setPreview(null);
                      setStaleMessage("");
                    }}
                  />
                  <span>{escapeControl(p.name || pid)}</span>
                </label>
              );
            })}
        </fieldset>
      )}

      {preview && (
        <Note title={`Preview ready · ${fmt(previewChanges.length)} affected`}>
          {previewChanges.length === 0 ? (
            <p>No active device effective assignments change immediately.</p>
          ) : (
            <ul>
              {previewChanges.slice(0, 10).map((c) => (
                <li key={`${c.kind}:${c.id}`}>
                  {escapeControl(c.name || c.id)} ({escapeControl(c.kind)}):{" "}
                  {escapeControl(
                    c.before.ordinary.profile ||
                      (c.before.ordinary.refusal ? assignmentReason(c.before.ordinary.refusal) : "Unassigned"),
                  )}{" "}
                  →{" "}
                  {escapeControl(
                    c.after.ordinary.profile ||
                      (c.after.ordinary.refusal ? assignmentReason(c.after.ordinary.refusal) : "Unassigned"),
                  )}
                </li>
              ))}
            </ul>
          )}
        </Note>
      )}

      <div className="live-banner-actions">
        <button
          type="button"
          className="action secondary"
          disabled={!hasChanges || previewMutation.isPending}
          onClick={() => void runPreview()}
        >
          {previewMutation.isPending ? "Previewing…" : "Preview changes"}
        </button>
        <button
          type="button"
          className="action primary"
          disabled={!previewToken || !hasChanges || saveMutation.isPending}
          onClick={() => void applyReviewed()}
        >
          {saveMutation.isPending ? "Saving…" : "Apply assignment"}
        </button>
        {dirty && (
          <button
            type="button"
            className="text-link"
            onClick={() => {
              setDraft(null);
              setPreview(null);
              setError("");
              setStaleMessage("");
            }}
          >
            Cancel
          </button>
        )}
      </div>
    </Section>
  );
}

interface NetworkPolicyDraft {
  ipv6: NetworkPolicy["ipv6"];
  destination: NetworkPolicy["destination"];
  addEntries: boolean;
  granularity: NetworkPolicy["granularity"];
  onFull: NetworkPolicy["on_full"];
  confirmBeforeAnswer: boolean;
}

function NetworkPolicyEditor({ policyRow }: Readonly<{ policyRow: PolicyRow }>) {
  const { notify } = useLiveSession();
  const savePolicy = useSaveNetworkPolicy();
  const saved = policyRow.policy;

  const savedIpv6 = saved.ipv6 ?? "reject";
  const savedDestination = saved.destination ?? "off";
  const savedAddEntries = saved.add_entries ?? true;
  const savedGranularity = saved.granularity ?? "per_device";
  const savedOnFull = saved.on_full ?? "reply_anyway";
  const savedConfirm = saved.confirm_before_answer ?? false;

  const [draft, setDraft] = useState<NetworkPolicyDraft | null>(null);

  function patchDraft(patch: Partial<NetworkPolicyDraft>) {
    setDraft((prev) => {
      const base: NetworkPolicyDraft = prev ?? {
        ipv6: savedIpv6,
        destination: savedDestination,
        addEntries: savedAddEntries,
        granularity: savedGranularity,
        onFull: savedOnFull,
        confirmBeforeAnswer: savedConfirm,
      };
      return { ...base, ...patch };
    });
  }

  const ipv6 = draft?.ipv6 ?? savedIpv6;
  const destination = draft?.destination ?? savedDestination;
  const addEntries = draft?.addEntries ?? savedAddEntries;
  const granularity = draft?.granularity ?? savedGranularity;
  const onFull = draft?.onFull ?? savedOnFull;
  const confirmBeforeAnswer = draft?.confirmBeforeAnswer ?? savedConfirm;

  const normalizePolicy = (
    dest: NetworkPolicy["destination"],
    ae: boolean,
    g: NetworkPolicy["granularity"],
    f: NetworkPolicy["on_full"],
    c: boolean,
  ) =>
    dest === "off"
      ? {
          addEntries: true,
          granularity: "per_device" as const,
          onFull: "reply_anyway" as const,
          confirm: false,
        }
      : { addEntries: ae, granularity: g, onFull: f, confirm: ae ? c : false };

  const effective = normalizePolicy(destination, addEntries, granularity, onFull, confirmBeforeAnswer);
  const savedEffective = normalizePolicy(
    savedDestination,
    savedAddEntries,
    savedGranularity,
    savedOnFull,
    savedConfirm,
  );

  const dirty =
    ipv6 !== savedIpv6 ||
    destination !== savedDestination ||
    effective.addEntries !== savedEffective.addEntries ||
    effective.granularity !== savedEffective.granularity ||
    effective.onFull !== savedEffective.onFull ||
    effective.confirm !== savedEffective.confirm ||
    Boolean(policyRow.suspended);

  async function handleSave() {
    if (!policyRow.generation) {
      throw new Error("Controller generation is unavailable for this network.");
    }
    try {
      await savePolicy.mutateAsync({
        edge: policyRow.edge,
        generation: policyRow.generation,
        policy: {
          network: policyRow.network,
          ipv6,
          destination,
          add_entries: effective.addEntries,
          granularity: effective.granularity,
          on_full: effective.onFull,
          confirm_before_answer: effective.confirm,
        },
      });
      setDraft(null);
      notify("Network policy saved");
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <Section title="IPv6 DNS and destination firewall">
      {policyRow.suspended && (
        <Note severity="warning" title="Policy suspended">
          <p>{escapeControl(policyRow.suspended)} Save to confirm it under the current controller generation.</p>
        </Note>
      )}
      {!policyRow.editable && policyRow.reason && (
        <Note title="Policy read-only">
          <p>{escapeControl(policyRow.reason)}</p>
        </Note>
      )}
      <InlineEdit
        dirty={dirty && policyRow.editable}
        cancel={() => setDraft(null)}
        apply={handleSave}
        submit="Save policy"
      >
        <div className="field">
          IPv6 DNS
          <Choice
            label="IPv6 DNS"
            value={ipv6}
            options={[
              { value: "reject", label: "Reject IPv6 DNS" },
              { value: "redirect", label: "Redirect IPv6 DNS to Picket" },
            ]}
            onChange={(v) => patchDraft({ ipv6: v as NetworkPolicy["ipv6"] })}
          />
        </div>
        <div className="field">
          Destination firewall
          <Choice
            label="Destination firewall"
            value={destination}
            options={[
              { value: "off", label: "Off" },
              { value: "monitor", label: "Monitor" },
              { value: "enforce", label: "Enforce" },
            ]}
            onChange={(v) => patchDraft({ destination: v as NetworkPolicy["destination"] })}
          />
        </div>
        {destination !== "off" && (
          <>
            <Toggle
              label="Admit entries from DNS answers"
              value={addEntries}
              onChange={(next) =>
                patchDraft({ addEntries: next, ...(next ? {} : { confirmBeforeAnswer: false }) })
              }
            />
            <div className="field">
              Scope
              <Choice
                label="Firewall scope"
                value={granularity}
                options={[
                  { value: "per_device", label: "Requesting device" },
                  { value: "whole_network", label: "Whole network" },
                ]}
                onChange={(v) => patchDraft({ granularity: v as NetworkPolicy["granularity"] })}
              />
            </div>
            <div className="field">
              When set is full
              <Choice
                label="When set is full"
                value={onFull}
                options={[
                  { value: "reply_anyway", label: "Reply anyway" },
                  { value: "servfail", label: "Return SERVFAIL" },
                ]}
                onChange={(v) => patchDraft({ onFull: v as NetworkPolicy["on_full"] })}
              />
            </div>
            {addEntries && (
              <Toggle
                label="Confirm before answering (Enforce)"
                value={confirmBeforeAnswer}
                onChange={(v) => patchDraft({ confirmBeforeAnswer: v })}
              />
            )}
          </>
        )}
      </InlineEdit>
    </Section>
  );
}

function GlobalFirewallGraceEditor() {
  const { notify } = useLiveSession();
  const settingsQuery = useSettings();
  const saveSettings = useSaveSettings();
  const savedGrace = settingsQuery.data?.settings.firewall?.grace_s ?? 120;
  const [draftGrace, setDraftGrace] = useState<string | null>(null);
  const [error, setError] = useState("");
  const grace = draftGrace ?? String(savedGrace);

  async function applyGrace() {
    setError("");
    const parsed = Number(grace.trim());
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > 86_400) {
      setError("Grace period must be an integer between 0 and 86,400 seconds.");
      throw new Error("Grace period must be between 0 and 86,400 seconds.");
    }
    try {
      await saveSettings.mutateAsync({
        patch: { firewall: { grace_s: parsed } },
        baseVersion: settingsQuery.data?.version,
      });
      setDraftGrace(null);
      notify("Global DNS expiry grace saved");
    } catch (e) {
      if (e instanceof StaleSettings) {
        setError(e.message);
      }
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <Section title="Global firewall grace">
      <p>Applies across all gateways and networks (0–86,400 seconds, default 120 s).</p>
      <InlineEdit
        dirty={grace !== String(savedGrace)}
        cancel={() => {
          setDraftGrace(null);
          setError("");
        }}
        apply={applyGrace}
        submit="Save grace period"
      >
        <label className="field">
          Grace after DNS expiry (seconds)
          <SettingInput
            aria-label="Grace after DNS expiry (seconds)"
            type="number"
            min={0}
            max={86400}
            value={grace}
            onChange={(e) => setDraftGrace(e.target.value)}
          />
          {error && <span className="field-error">{error}</span>}
        </label>
      </InlineEdit>
    </Section>
  );
}

export function LiveNetworkInspector({
  networkKey,
  tab,
  setTab,
  go,
  dismiss,
}: Readonly<{
  networkKey: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}>) {
  const { notify } = useLiveSession();
  const parsed = decodeNetworkKey(networkKey);
  const networksQuery = useUnifiNetworks(parsed?.edge);
  const bindingsQuery = useUnifiBindings(parsed?.edge);
  const policiesQuery = useUnifiNetworkPolicies(parsed?.edge);
  const statusQuery = useControllerStatus();
  const profilesQuery = useEntities("profiles");
  const settingsQuery = useSettings();
  const dismissCleanup = useDismissNatCleanup();
  const [dismissError, setDismissError] = useState("");

  const network = parsed
    ? networksQuery.data?.find((n) => n.edge === parsed.edge && n.id === parsed.networkId)
    : undefined;
  const bindings = bindingsQuery.data ?? [];
  const primary = parsed ? primaryBindingOf(bindings, parsed.edge, parsed.networkId) : undefined;
  const additional = parsed ? additionalBindingsOf(bindings, parsed.edge, parsed.networkId) : [];
  const policyRow = parsed
    ? policiesQuery.data?.find((p) => p.edge === parsed.edge && p.network === parsed.networkId)
    : undefined;
  const edgeUnifi = parsed ? statusQuery.data?.edges.find((e) => e.edge === parsed.edge) : undefined;
  const profiles = profilesQuery.data ?? [];
  const graceS = settingsQuery.data?.settings.firewall?.grace_s ?? 120;

  const title = escapeControl(network?.name || parsed?.networkId || networkKey);

  if (!parsed) {
    return (
      <>
        <div className="panel-head">
          <strong>Invalid network</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <Note severity="warning" title="Invalid network route">
              <p>Network routes require both gateway and network identifiers.</p>
            </Note>
          </div>
        </div>
      </>
    );
  }

  if (networksQuery.isPending || bindingsQuery.isPending) {
    return (
      <>
        <div className="panel-head">
          <strong>{title}</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <p data-settings-loading="true">Loading network…</p>
          </div>
        </div>
      </>
    );
  }

  if (!network) {
    return (
      <>
        <div className="panel-head">
          <strong>Network not found</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <Note severity="warning" title="Network not found">
              <p>This network is not present in the latest UniFi inventory.</p>
            </Note>
          </div>
        </div>
      </>
    );
  }

  const netSubnets = network.subnets ?? [];
  const facts: FactRow[] = [
    { label: "Network ID", value: <code>{escapeControl(network.id ?? "")}</code> },
    { label: "VLAN", value: network.vlan != null ? String(network.vlan) : "Default" },
    { label: "Subnets", value: netSubnets.length > 0 ? netSubnets.join(", ") : "—" },
    { label: "Default profile", value: profileName(profiles, primary?.profile) },
    {
      label: "Additional profiles",
      value: additional.length > 0 ? additional.map((b) => profileName(profiles, b.profile)).join(", ") : "None",
    },
    { label: "IPv6 DNS", value: escapeControl(policyRow?.policy.ipv6 ?? "reject") },
    { label: "Destination firewall", value: escapeControl(policyRow?.policy.destination ?? "off") },
    { label: "DNS expiry grace (global)", value: `${fmt(graceS)} s` },
  ];

  const overview = (
    <>
      <Identity icon={<Network size={22} />} title={title}>
        <State tone={network.enabled ? "green" : "gray"}>{network.enabled ? "Enabled" : "Disabled"}</State>
        {network.vlan != null && <> · VLAN {network.vlan}</>}
      </Identity>

      {edgeUnifi && !edgeUnifi.ready && (
        <Note severity="warning" title="UniFi inventory not ready">
          <p>
            Controller state is <strong>{escapeControl(edgeUnifi.state)}</strong>.
            {edgeUnifi.lease_expires_at ? <> Lease expires {timestamp(edgeUnifi.lease_expires_at)}.</> : null}
          </p>
        </Note>
      )}

      <Section title="Network details">
        <FactList rows={facts} />
      </Section>

      {policyRow && policyRow.nat.length > 0 && (
        <Section title="UniFi DNS redirects">
          {dismissError && (
            <Note severity="warning" title="Could not dismiss cleanup rule">
              <p>{dismissError}</p>
            </Note>
          )}
          {policyRow.nat.map((r, i) => (
            <div key={`${r.key}:${r.marker ?? i}`} className="live-card">
              <FactList
                rows={[
                  { label: "Family", value: (r.family ?? "ipv4").toUpperCase() },
                  { label: "State", value: escapeControl(r.state ?? "unknown") },
                  ...(r.rule_description ? [{ label: "Rule", value: <code>{escapeControl(r.rule_description)}</code> }] : []),
                  ...(r.target ? [{ label: "Target", value: <code>{escapeControl(r.target)}</code> }] : []),
                ]}
              />
              {r.error?.detail && <p className="field-error">{escapeControl(r.error.detail)}</p>}
              {r.state === "cleanup_pending" && r.marker && (
                <button
                  type="button"
                  className="action secondary"
                  disabled={dismissCleanup.isPending}
                  onClick={() => {
                    setDismissError("");
                    void dismissCleanup
                      .mutateAsync(r.marker as string)
                      .then(() => notify("Cleanup rule dismissed"))
                      .catch((e: unknown) => setDismissError(mapWriteError(e).message));
                  }}
                >
                  Dismiss cleanup rule
                </button>
              )}
            </div>
          ))}
        </Section>
      )}

      <Section title="Related">
        <LinkRow
          go={go}
          page="unifi"
          id={network.edge}
          label={escapeControl(network.edge)}
          meta="Gateway"
          icon={<Router size={16} />}
        />
        {primary && primary.profile !== NONE_PROFILE && (
          <LinkRow
            go={go}
            page="profiles"
            id={primary.profile}
            label={profileName(profiles, primary.profile)}
            meta="Default profile"
            icon={<ShieldCheck size={16} />}
          />
        )}
      </Section>
    </>
  );

  const settings = (
    <>
      {bindingsQuery.error ? (
        <Note severity="critical" title="Could not load network assignments">
          <p>{errorMessage(bindingsQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void bindingsQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      ) : (
        <NetworkAssignmentEditor
          key={`assign:${network.edge}:${network.id ?? ""}`}
          network={network}
          primary={primary}
          existingAdditional={additional}
          profiles={profiles}
        />
      )}
      {policyRow && (
        <NetworkPolicyEditor
          key={`policy:${policyRow.edge}:${policyRow.network}`}
          policyRow={policyRow}
        />
      )}
      <GlobalFirewallGraceEditor />
    </>
  );

  return (
    <>
      <div className="panel-head">
        <strong>{title}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <Panels
          tab={tab}
          setTab={setTab}
          items={[
            { label: "Overview", content: overview },
            { label: "Settings", content: settings },
          ]}
        />
      </div>
    </>
  );
}
