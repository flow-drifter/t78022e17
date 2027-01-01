import { relativeTime } from "./time";
import { Cable } from "lucide-react";
import { ActionHint, QuickActions, UnavailableAction } from "./actions";
import { isIpAddress } from "../src/lib/ip";
import { pemProblem } from "../src/lib/pem";
import type { Area, Entry, Values } from "./catalog";
import type { DetailProps } from "./inventory";
import { FactList, type FactRow, GatewayLabel, LinkRow, Section, State, TestResult } from "./shared";
import { type Data } from "./model";
import { icons } from "./icons";

function validateQueue(values: Values) {
  const queue = /^https:\/\/sqs\.[a-z0-9-]{1,32}\.amazonaws\.com\/\d{12}\/([A-Za-z0-9_-]+(?:\.fifo)?)$/.exec(
    String(values.url),
  );
  if (!queue?.[1] || queue[1].length > 80) {
    throw new Error("Use a queue URL like https://sqs.eu-west-1.amazonaws.com/123456789012/lists.");
  }
  if (!values.accessSecret && !/^[a-zA-Z0-9]{16,128}$/.test(String(values.access))) {
    throw new Error("Use 16–128 letters or numbers for the access key ID, or choose a secret.");
  }
}

function validateProxyEndpoint(address: string) {
  const endpoint = /^(?:\[([:\da-fA-F.]+)\]|([\d.]+)):(\d{1,5})$/.exec(address);
  const host = endpoint?.[1] ?? endpoint?.[2] ?? "";
  const port = Number(endpoint?.[3]);
  const invalidIpv6Brackets = !!endpoint?.[1] && !endpoint[1].includes(":");
  if (!endpoint || !isIpAddress(host) || invalidIpv6Brackets || port < 1 || port > 65535) {
    throw new Error("Enter an IP address and port, e.g. 192.0.2.10:443 or [2001:db8::1]:443.");
  }
}

function validateProxy(id: string, values: Values, data: Data) {
  validateProxyEndpoint(String(values.address));
  if (values.core !== "Yes") {
    if (values.reach === "No gateways") throw new Error("Allow Core or at least one gateway to use this proxy.");
    if ([...data.queues, ...data.providers, ...data.lookups].some((r) => r.values.proxy === id)) {
      throw new Error("A queue, feed provider or lookup provider still needs this proxy from Core.");
    }
  }
  if (values.access) {
    const rawAccess = String(values.access);
    const tooLong = new TextEncoder().encode(rawAccess).length > 255;
    const badHttpUser = values.protocol !== "SOCKS5" && /[:\p{Cc}]/u.test(rawAccess);
    if (tooLong || badHttpUser) {
      throw new Error("Use a username of at most 255 bytes. HTTP usernames cannot contain colons or control characters.");
    }
  }
  if (values.certificate) {
    const problem = pemProblem(String(values.certificate), false);
    if (problem) throw new Error(problem);
  }
  if (values.serverName && !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/i.test(String(values.serverName))) {
    throw new Error("Use a hostname without a port or protocol.");
  }
}

export function validateConnection(page: Area, id: string, values: Values, data: Data) {
  if (
    values.proxy &&
    (page === "queues" || page === "providers" || page === "lookups") &&
    !data.proxies.some((p) => p.id === values.proxy && p.values.core === "Yes")
  ) {
    throw new Error("Select a proxy reachable from Core.");
  }
  if (page === "queues") validateQueue(values);
  if (page === "proxies") validateProxy(id, values, data);
}

type Props = { item: Entry; ctx: DetailProps };
export function proxyAllows(v: Values, source: string) {
  return source === "core" ? v.core === "Yes"
    : v.reach === "All gateways" || (v.reach === "Selected gateways" && v.reachableEdges?.includes(source));
}

export function ProxyHealth({ item, ctx }: Readonly<Props>) {
  const { data, demo, go, changed } = ctx;
  const v = item.values;
  const core = proxyAllows(v, "core");
  const gateways = data.edges.filter((e) => proxyAllows(v, e.id));
  const last = demo.proxyTests.get(item.id);
  function test() {
    demo.proxyTests.set(item.id, {
      at: new Date().toISOString(),
      reachable: gateways.filter((e) => e.online).map((e) => e.id),
      skipped: gateways.filter((e) => !e.online).map((e) => e.id),
    });
    changed("Simulated connection test completed");
  }
  const sources = (ids: string[], includeCore = false) => (
    <div className="proxy-sources">
      {includeCore && <span>Picket Core</span>}
      {ids.map((id) => <GatewayLabel key={id} data={data} edge={id} go={go} />)}
    </div>
  );
  return (
    <>
      <QuickActions>
        {core || gateways.some((e) => e.online) ? (
          <ActionHint hint="Simulate access to this proxy from the selected sources. Offline gateways are skipped.">
            <button type="button" className="action secondary" onClick={test}>
              <Cable />
              Test connection
            </button>
          </ActionHint>
        ) : (
          <UnavailableAction reason="No test sources are online. Check gateway access in Settings.">
            <Cable />
            Test connection
          </UnavailableAction>
        )}
      </QuickActions>
      {last && (
        <TestResult
          target={`${String(v.protocol)} · ${String(v.address)}`}
          at={last.at}
          passed
          outcome={`${last.reachable.length + Number(core)} reachable`}
        >
          <FactList
            rows={[
              { label: "Tested from", value: sources(last.reachable, core) },
              ...(last.skipped.length ? [{ label: "Skipped (offline)", value: sources(last.skipped) }] : []),
            ]}
          />
        </TestResult>
      )}
    </>
  );
}

export function QueueHealth({ item, ctx }: Readonly<Props>) {
  const { data, demo, go } = ctx;
  const subscribers = data.providers.filter((p) => p.values.trigger === "SQS" && p.values.queue === item.id);
  const polling = subscribers.some((p) => p.values.enabled === "Yes");
  const status = demo.queueHealth(item);
  const pollTime = status?.last_receive_at ? relativeTime(status.last_receive_at, Date.now()) : "Waiting";
  const messageTime = status?.last_message_at ? relativeTime(status.last_message_at, Date.now()) : "None";
  const unreadableRow: FactRow[] = status?.unreadable ? [{ label: "Unreadable", value: status.unreadable }] : [];
  const queueRows: FactRow[] = [
    { label: "Last poll", value: pollTime },
    { label: "Last message", value: messageTime },
    { label: "Received", value: status?.received ?? 0 },
    { label: "Matched", value: status?.matched ?? 0 },
    { label: "Unmatched", value: status?.unmatched ?? 0 },
    ...unreadableRow,
  ];
  return (
    <>
      <Section title="Queue activity" action={polling ? <span className="green">Polling</span> : "Idle"}>
        {polling ? (
          <>
            <FactList rows={queueRows} />
            {status?.last_unreadable && <p>Last unreadable message · {status.last_unreadable}</p>}
          </>
        ) : (
          <p>Polling starts when an enabled feed provider uses this queue.</p>
        )}
      </Section>
      <Section title="Subscribers">
        {!subscribers.length && <p>Choose this queue in a feed provider’s schedule.</p>}
        {subscribers.map((p) => {
          const { last, checking } = demo.providerChecks(p.id, data.readAt);
          return (
            <LinkRow
              key={p.id}
              page="providers"
              id={p.id}
              go={go}
              label={p.name}
              meta={subscriberStatus(p.values.enabled === "Yes", checking, last)}
              icon={<icons.providers />}
            />
          );
        })}
      </Section>
    </>
  );
}

function subscriberStatus(enabled: boolean, checking: boolean, last?: { ok: boolean }) {
  if (!enabled) return <State>Disabled</State>;
  if (checking) return "Checking";
  if (!last) return "Not checked";
  return last.ok ? <span className="green">Check passed</span> : <span className="red">Check failed</span>;
}
