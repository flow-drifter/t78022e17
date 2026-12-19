import { relativeTime } from "./time";
import { Cable } from "lucide-react";
import { ActionHint, QuickActions, UnavailableAction } from "./actions";
import { isIpAddress } from "../src/lib/ip";
import { pemProblem } from "../src/lib/pem";
import type { Area, Entry, Values } from "./catalog";
import type { DetailProps } from "./inventory";
import { FactList, GatewayLabel, LinkRow, Section, TestResult } from "./shared";
import { type Data } from "./model";
import { icons } from "./icons";

export function validateConnection(page: Area, id: string, values: Values, data: Data) {
  if (
    values.proxy &&
    (page === "queues" || page === "providers") &&
    !data.proxies.some((p) => p.id === values.proxy && p.values.core === "Yes")
  )
    throw Error("Select a proxy reachable from Core.");
  if (page === "queues") {
    const queue = /^https:\/\/sqs\.[a-z0-9-]{1,32}\.amazonaws\.com\/\d{12}\/([A-Za-z0-9_-]+(?:\.fifo)?)$/.exec(
      String(values.url),
    );
    if (!queue?.[1] || queue[1].length > 80)
      throw Error("Use a queue URL like https://sqs.eu-west-1.amazonaws.com/123456789012/lists.");
    if (!values.accessSecret && !/^[a-zA-Z0-9]{16,128}$/.test(String(values.access)))
      throw Error("Use 16–128 letters or numbers for the access key ID, or choose a secret.");
  }
  if (page !== "proxies") return;
  const endpoint = /^(?:\[([:\da-fA-F.]+)\]|([\d.]+)):(\d{1,5})$/.exec(String(values.address));
  if (
    !endpoint ||
    !isIpAddress(endpoint[1] ?? endpoint[2] ?? "") ||
    (endpoint[1] && !endpoint[1].includes(":")) ||
    Number(endpoint[3]) < 1 ||
    Number(endpoint[3]) > 65535
  )
    throw Error("Enter an IP address and port, e.g. 192.0.2.10:443 or [2001:db8::1]:443.");
  if (values.core !== "Yes") {
    if (values.reach === "No gateways") throw Error("Allow Core or at least one gateway to use this proxy.");
    if ([...data.queues, ...data.providers].some((r) => r.values.proxy === id))
      throw Error("A queue or feed provider still needs this proxy from Core.");
  }
  if (
    values.access &&
    (new TextEncoder().encode(String(values.access)).length > 255 ||
      (values.protocol !== "SOCKS5" && /[:\p{Cc}]/u.test(String(values.access))))
  )
    throw Error("Use a username of at most 255 bytes. HTTP usernames cannot contain colons or control characters.");
  if (values.certificate) {
    const problem = pemProblem(String(values.certificate), false);
    if (problem) throw Error(problem);
  }
  if (values.serverName && !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/i.test(String(values.serverName)))
    throw Error("Use a hostname without a port or protocol.");
}

type Props = { item: Entry; ctx: DetailProps };
export function proxyAllows(v: Values, source: string) {
  return source === "core" ? v.core === "Yes"
    : v.reach === "All gateways" || (v.reach === "Selected gateways" && v.reachableEdges?.includes(source));
}

export function ProxyHealth({ item, ctx }: Props) {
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
              ["Tested from", sources(last.reachable, core)],
              ...(last.skipped.length ? [["Skipped (offline)", sources(last.skipped)] as const] : []),
            ]}
          />
        </TestResult>
      )}
    </>
  );
}

export function QueueHealth({ item, ctx }: Props) {
  const { data, demo, go } = ctx;
  const subscribers = data.providers.filter((p) => p.values.trigger === "SQS" && p.values.queue === item.id);
  const polling = subscribers.some((p) => p.values.enabled === "Yes");
  const status = demo.queueHealth(item);
  return (
    <>
      <Section title="Queue activity" action={polling ? <span className="green">Polling</span> : "Idle"}>
        {polling ? (
          <>
            <FactList
              rows={[
                ["Last poll", status?.last_receive_at ? relativeTime(status.last_receive_at, Date.now()) : "Waiting"],
                ["Last message", status?.last_message_at ? relativeTime(status.last_message_at, Date.now()) : "None"],
                ["Received", status?.received ?? 0],
                ["Matched", status?.matched ?? 0],
                ["Unmatched", status?.unmatched ?? 0],
                ...(status?.unreadable ? [["Unreadable", status.unreadable] as const] : []),
              ]}
            />
            {status?.last_unreadable && <p>Last unreadable message · {status.last_unreadable}</p>}
          </>
        ) : (
          <p>Polling starts when an enabled feed provider uses this queue.</p>
        )}
      </Section>
      <Section title="Subscribers">
        {!subscribers.length && <p>Choose this queue in a feed provider’s schedule.</p>}
        {subscribers.map((p) => {
          const { last, checking } = demo.providerChecks(p.id);
          const status =
            p.values.enabled !== "Yes" ? (
              "Disabled"
            ) : checking ? (
              "Checking"
            ) : !last ? (
              "Not checked"
            ) : last.ok ? (
              <span className="green">Check passed</span>
            ) : (
              <span className="red">Check failed</span>
            );
          return (
            <LinkRow key={p.id} page="providers" id={p.id} go={go} label={p.name} meta={status} icon={<icons.providers />} />
          );
        })}
      </Section>
    </>
  );
}
