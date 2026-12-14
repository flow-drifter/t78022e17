import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import type { NetworkPolicy, NatResult, PolicyRow } from "@/api/schema";
import { errorMessage } from "@/api/errors";
import { qk, useControllerStatus, useEdgeStatus } from "@/api/queries";
import { Confirm } from "@/components/patterns/confirm";
import { Field } from "@/components/patterns/field";
import { IdSelect } from "@/components/patterns/select";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { formatTime } from "@/lib/format";

const path = "/api/ui/v1/unifi/network-policies";
const modes = { off: "Off", check: "Check", manage: "Manage", reject: "Reject", redirect: "Redirect", monitor: "Monitor", enforce: "Enforce" };

export function useNetworkPolicies(edge?: string) {
  return useQuery({
    queryKey: ["unifi", "network-policies", edge],
    queryFn: ({ signal }) => unwrap(client.GET(path, { signal, params: { query: { edge } } })),
    refetchInterval: 15_000,
  });
}

export function policySummary(p: NetworkPolicy) {
  return [modes[p.redirect ?? "off"], modes[p.destination ?? "off"]].join(" · ");
}

function PolicyField<T extends keyof typeof modes>({ label, help, options, value, change, disabled, unavailable }: {
  label: string; help: string; options: T[]; value: T; change: (v: T) => void; disabled: boolean; unavailable?: T;
}) {
  return <Field className="max-w-none sm:grid-cols-[1fr_minmax(12rem,35%)] sm:items-center sm:gap-x-6 sm:[&>div]:block sm:[&_p]:mt-1" label={label} help={help}>
    {(control) => <IdSelect {...control} value={value} disabled={disabled}
      options={options.map((v) => ({ value: v, label: modes[v], disabled: v === unavailable }))}
      onChange={(v) => {
        const item = options.find((o) => o === v);
        if (item) change(item);
      }} />}
  </Field>;
}

function useSavePolicy({ edge, site, generation }: PolicyRow) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (policy: NetworkPolicy) => {
      if (!generation) throw new Error("Refresh the controller before changing policy.");
      return unwrap(client.PUT(path, { body: { edge, site, generation, policy } }));
    },
    onSettled: () => Promise.all([
      qc.invalidateQueries({ queryKey: ["unifi", "network-policies"] }),
      qc.invalidateQueries({ queryKey: qk.edges }),
    ]),
  });
}

export function MissingPolicy({ view }: { view: PolicyRow }) {
  const save = useSavePolicy(view);
  const { edge, site, network } = view;
  return <div className="space-y-2 border-l-2 pl-3 text-small">
    <p>{view.name || "Network missing"} · <SafeText>{edge}</SafeText> · <SafeText>{site}</SafeText> · <SafeText>{network}</SafeText> · {policySummary(view.policy)}</p>
    {view.reason && <p><SafeText>{view.reason}</SafeText></p>}
    <Confirm title="Turn off this network policy?" confirmLabel="Turn off policy"
      description="Existing UniFi blocks still apply. Verify redirect cleanup before stopping the edge."
      onConfirm={() => save.mutate({ network, redirect: "off", ipv6: "reject", destination: "off" })}>
      <Button disabled={save.isPending || !view.editable || !view.generation}>Turn off policy</Button>
    </Confirm>
    {save.error && <p role="alert">{errorMessage(save.error)}</p>}
  </div>;
}

export function Cleanup({ view, rule }: { view: PolicyRow; rule: NatResult }) {
  const qc = useQueryClient();
  const dismiss = useMutation({
    mutationFn: (marker: string) => unwrap(client.DELETE("/api/ui/v1/unifi/network-policies/cleanup/{marker}", {
      params: { path: { marker } },
    })),
    onSettled: () => qc.invalidateQueries({ queryKey: ["unifi", "network-policies"] }),
  });
  const { marker, error } = rule;
  const manual = error?.code === "released" || error?.code === "unproven";
  return <div className="space-y-2 border-l-2 pl-3 text-small">
    <p role="alert">Redirect cleanup pending · <SafeText>{view.edge}</SafeText> · <SafeText>{view.site}</SafeText> · <SafeText>{view.network}</SafeText> · {rule.family === "ipv6" ? "IPv6" : "IPv4"}
      {rule.rule_id && <> · <SafeText mono>{rule.rule_id}</SafeText></>}</p>
    {error && <p><SafeText>{error.detail ?? error.code}</SafeText></p>}
    {manual && marker ? <Confirm title="Dismiss this cleanup reminder?" confirmLabel="Dismiss reminder"
      description="First verify the rule in UniFi and remove it there if needed. Dismissing only clears this reminder."
      onConfirm={() => dismiss.mutate(marker)}>
      <Button disabled={dismiss.isPending}>Review cleanup</Button>
    </Confirm> : <p>Verify removal in UniFi before stopping the edge. Automatic cleanup needs controller write access.</p>}
    {dismiss.error && <p role="alert">{errorMessage(dismiss.error)}</p>}
  </div>;
}

function Coverage({ view }: { view: PolicyRow }) {
  const { status } = view;
  const edge = useEdgeStatus(view.edge, 15_000);
  const online = !edge.isError && edge.data?.online;
  return <div className="space-y-2 border-t pt-3 text-small">
    <h3 className="font-medium">Last edge and controller checks</h3>
    {!online && <output>{!edge.isError && edge.data?.online === false ? "Edge offline." : "Edge connection unverified."} These results are historical. Managed redirects can still send DNS to an unavailable listener.</output>}
    <p>Check the listener and both address families before retiring a port. Firewall rules can remain in place when the listener is down.</p>
    {view.status_at && <p>Last edge report · {formatTime(view.status_at)}</p>}
    {status?.interface && <p>Ingress · <SafeText mono>{status.interface}</SafeText></p>}
    {status?.ingress_reason && <p><SafeText>{status.ingress_reason}</SafeText></p>}
    <div className="grid gap-3 sm:grid-cols-2">
    {(["ipv4", "ipv6"] as const).map((family) => {
      const report = status?.families?.find((f) => f.family === family);
      const rules = view.nat.filter((r) => r.family === family && r.state !== "cleanup_pending");
      return <div key={family} className="space-y-1 border-l-2 pl-3">
        <h4 className="font-medium">{family === "ipv4" ? "IPv4" : "IPv6"}</h4>
        {report && status ? <>
          <p>Last DNS check · {report.dns ?? "unverified"} {report.target && <SafeText mono>{report.target}</SafeText>}</p>
          {report.dns_reason && <p><SafeText>{report.dns_reason}</SafeText></p>}
          <p>Last destination check · {report.destination?.replaceAll("_", " ") ?? "unverified"}</p>
          {report.destination_reason && <p><SafeText>{report.destination_reason}</SafeText></p>}
        </> : <p>Edge coverage unverified</p>}
        {rules.map((rule) => <div key={rule.key ?? family}>
          <p>Controller · {rule.state?.replaceAll("_", " ") ?? "unverified"} · {formatTime(rule.at)}</p>
          {(rule.rule_id || rule.matched) && <p>{rule.rule_id ? "Owned" : "Existing"} rule · <SafeText mono>{rule.rule_id ?? rule.matched}</SafeText></p>}
          {!!rule.conflicts?.length && <p>Conflicting rules · <SafeText>{rule.conflicts.join(", ")}</SafeText></p>}
          {rule.drift && <p>The rule differed from the requested policy.</p>}
          {rule.error && <p><SafeText>{rule.error.detail ?? rule.error.code}</SafeText></p>}
        </div>)}
      </div>;
    })}
    </div>
  </div>;
}

export function NetworkPolicyEditor({ view, name }: { view: PolicyRow; name: string }) {
  const controller = useControllerStatus();
  const { edge, site, generation, policy: saved, can_manage: manage } = view;
  const [policy, set] = useState(saved);
  const { redirect = "off", ipv6 = "reject", destination = "off" } = policy;
  const write = useSavePolicy(view);
  const disabled = !view.editable || write.isPending || controller.isError || !generation || generation !== controller.data?.controller?.generation;
  if (view.off_only) return <section className="space-y-4">
    <h2 className="text-section font-semibold">DNS redirection and destination access</h2>
    <MissingPolicy view={view} />
    <Coverage view={view} />
  </section>;
  const changed = redirect !== (saved.redirect ?? "off") || ipv6 !== (saved.ipv6 ?? "reject") || destination !== (saved.destination ?? "off");
  return <section className="space-y-4">
    <h2 className="text-section font-semibold">DNS redirection and destination access</h2>
    {view.suspended && <div role="alert" className="space-y-1 text-small">
      <p className="font-medium">Network policy suspended</p>
      <p><SafeText>{view.suspended}</SafeText></p>
      <p>Verify the site, network and existing UniFi rules before confirming. Previously installed redirects may still be present.</p>
    </div>}
    {view.reason && <p><SafeText>{view.reason}</SafeText></p>}
    <PolicyField<NonNullable<NetworkPolicy["redirect"]>> label="DNS redirection" disabled={disabled} value={redirect}
      options={["off", "check", "manage"]} unavailable={manage ? undefined : "manage"}
      change={(v) => set({ ...policy, redirect: v, ipv6: v === "off" ? "reject" : ipv6 })}
      help="Check verifies TCP and UDP port 53 without writing to UniFi. Manage maintains Picket’s own redirect rules." />
    {!manage && <p className="text-small">Manage requires a controller with NAT support and write access.</p>}
    {redirect !== "off" && <PolicyField<NonNullable<NetworkPolicy["ipv6"]>> label="IPv6 DNS" disabled={disabled} value={ipv6}
      options={["reject", "redirect"]} change={(v) => set({ ...policy, ipv6: v })}
      help="Reject blocks IPv6 port 53 on the edge. Redirect requires a reachable IPv6 listener and a matching rule." />}
    <PolicyField<NonNullable<NetworkPolicy["destination"]>> label="Destination access" disabled={disabled} value={destination}
      options={["off", "monitor", "enforce"]} change={(v) => set({ ...policy, destination: v })}
      help="Monitor counts misses. Enforce opens destinations temporarily after eligible DNS answers where a UniFi block is verified." />
    {destination === "enforce" && <p className="text-small">With strict confirmation, DNS can return SERVFAIL if an entry is unconfirmed, even when a UniFi exception allows the connection.</p>}
    {(changed || view.suspended) && <Confirm title="Apply network policy?" confirmLabel="Apply policy" onConfirm={() => write.mutate({ network: view.network, redirect, ipv6: redirect === "off" ? "reject" : ipv6, destination })}
      description={<div className="space-y-2">
        <p><SafeText>{name}</SafeText> · <SafeText>{edge}</SafeText> · <SafeText>{site}</SafeText></p>
        {view.suspended && <p>Confirm these settings for network <SafeText mono>{view.network}</SafeText> on the current controller.</p>}
        <p>DNS redirection · {modes[redirect]}{redirect !== "off" && <> · IPv6 {modes[ipv6]}</>}</p>
        <p>Destination access · {modes[destination]}</p>
        {destination !== "enforce" && <p>Existing UniFi blocks still apply. Picket will open no destinations.</p>}
        {redirect === "manage" && <p>Managed redirects stay in place during an outage. Stopping the edge can interrupt DNS.</p>}
        {saved.redirect === "manage" && redirect !== "manage" && <p>Verify removal of owned redirects before stopping the edge. Cleanup requires write access.</p>}
      </div>}>
      <Button disabled={disabled || (redirect === "manage" && !manage)}>Review network policy</Button>
    </Confirm>}
    {write.error && <p role="alert">{errorMessage(write.error)}</p>}
    <Coverage view={view} />
  </section>;
}
