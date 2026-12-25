import { useState, type ReactNode } from "react";
import { KeyRound, Trash2 } from "lucide-react";
import { useSettings } from "@/api/queries/core";
import { useMakeSensorToken, useRemoveSensorToken } from "@/api/queries/edges";
import type { Alert, EdgeStatusView } from "@/api/types";
import { SENSOR_UNCERTAIN, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "../../console/copy";
import { Action, FactList, LinkRow, Note, QuickActions, Section, type FactRow } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { asRecord, strField } from "./helpers";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

type Sensor = NonNullable<EdgeStatusView["sensor"]>;
type Names = NonNullable<Sensor["names"]>;

const DEFAULT_DOH_PORT = 9853;

/** Why a tester may see nothing, in the words both the edge's page and the alert use. */
const AFTER_A_CHANGE =
  "A connection made right after a list, a profile, a temporary allow or the sensor's token changed is not reported, as the device may still use an answer from before. By default that takes about 10 minutes, longer with a long TTL in a profile.";

function minutes(seconds: number): string {
  const n = Math.ceil(seconds / 60);
  return n === 1 ? "1 minute" : `${fmt(n)} minutes`;
}

function namesRows(names: Names): FactRow[] {
  const uncertain = Object.entries(names.uncertain ?? {}).sort(([, a], [, b]) => b - a);
  const count = (name: string, n: number | undefined): FactRow[] => (n ? [{ label: name, value: fmt(n) }] : []);
  return [
    { label: "Names received", value: fmt(names.received ?? 0) },
    { label: "Blocked names reached", value: fmt(names.blocked ?? 0) },
    ...count("Left out, too many names", names.left_out),
    ...uncertain.map(([why, n]) => ({
      key: `uncertain-${why}`,
      label: `Not judged: ${label(SENSOR_UNCERTAIN, why)}`,
      value: fmt(n),
    })),
    ...count("Not readable", names.invalid),
    ...count("Too old, or ahead of the edge's clock", names.late),
    ...count("Requests with a wrong token", names.refused),
  ];
}

/** When a new or removed token takes effect. */
const WHEN_CHANGED = "once the edge has the change, usually within seconds. An offline edge keeps it until it is back.";

function lastReport(names: Sensor["names"]): ReactNode {
  if (!names) return "Not known yet";
  return names.last_at ? relativeTime(names.last_at) : "None since the edge started";
}

function SensorAddress({ settings }: Readonly<{ settings: ReturnType<typeof useSettings> }>) {
  if (!settings.data) return <>{settings.isError ? "Could not read the settings" : "Loading…"}</>;
  const dns = settings.data.settings.edge_dns;
  if (!dns?.name) return <>Nowhere: Encrypted DNS hostname is empty under Administration</>;
  const address = `https://${dns.name}:${dns.doh_port ?? DEFAULT_DOH_PORT}/v1/sensor/names`;
  return <CopyValue value={address} label="Copy the address" />;
}

function SensorNotes({ sensor, online }: Readonly<{ sensor: Sensor; online: boolean }>) {
  const settling = sensor.names?.settling_s ?? 0;
  return (
    <>
      {online && settling > 0 && (
        <Note title="Nothing is reported yet">
          <p>
            The edge started a short time ago and does not know what changed before. It reports blocked names again in
            about {minutes(settling)}.
          </p>
        </Note>
      )}
      {sensor.alerts >= sensor.max_alerts && (
        <Note severity="warning" title="No room for more alerts">
          <p>
            This edge has {fmt(sensor.alerts)} alerts about blocked names, as many as Core keeps. A new name gets none
            until some are deleted.
          </p>
        </Note>
      )}
    </>
  );
}

/** The network sensor whose names the edge takes: its token, its address and what became of the names. */
export function EdgeSensorSection({
  edgeId,
  displayName,
  online,
  sensor,
}: Readonly<{ edgeId: string; displayName: string; online: boolean; sensor: EdgeStatusView["sensor"] }>) {
  const { notify, sessionState } = useLiveSession();
  const settings = useSettings();
  const make = useMakeSensorToken();
  const remove = useRemoveSensorToken();
  // Core shows it this once.
  const [token, setToken] = useState<string>();
  // The page stays mounted behind the sign-in screen, where nobody may read it.
  if (token !== undefined && sessionState !== "ok") setToken(undefined);

  async function run<T>(what: Promise<T>): Promise<T> {
    try {
      return await what;
    } catch (e: unknown) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  const names = sensor?.names;
  return (
    <>
      <Section title="Network sensor">
        <p>
          A sensor at a mirror port can report the names devices connect to. Picket raises an alert when a device reaches
          a name it blocks for it, for example an app with a hard-coded address.
        </p>
        {token && (
          <Note title="The sensor's token">
            <p>Copy it now: it is not shown again.</p>
            <CopyValue value={token} label="Copy the token" />
          </Note>
        )}
        {sensor && <SensorNotes sensor={sensor} online={online} />}
        {sensor && (
          <FactList
            rows={[
              {
                label: "Sends to",
                value: <SensorAddress settings={settings} />,
              },
              { label: "Token made", value: timestamp(sensor.since) },
              {
                label: "Last report",
                value: lastReport(names),
              },
              ...(names ? namesRows(names) : []),
            ]}
          />
        )}
        {sensor && <p>{AFTER_A_CHANGE}</p>}
      </Section>
      <QuickActions>
        <Action
          icon={<KeyRound size={14} />}
          label={sensor ? "Replace token" : "Set up a sensor"}
          title={sensor ? "Replace the sensor's token?" : "Set up a network sensor?"}
          submit="Make token"
          apply={async () => {
            // The present token may be gone even if the answer is lost.
            setToken(undefined);
            const made = await run(make.mutateAsync(edgeId));
            make.reset();
            setToken(made.token);
            notify(`Sensor token made for ${displayName}`);
          }}
        >
          <p>
            Core makes a token with which a sensor can send names to <strong>{displayName}</strong>. It is shown once. If
            it does not appear, make another one.
            {sensor && ` The present one stops working ${WHEN_CHANGED}`}
          </p>
        </Action>
        {sensor && (
          <Action
            danger
            icon={<Trash2 size={14} />}
            label="Remove sensor"
            title="Remove the sensor?"
            submit="Remove sensor"
            apply={async () => {
              await run(remove.mutateAsync(edgeId));
              setToken(undefined);
              notify(`Sensor removed from ${displayName}`);
            }}
          >
            <p>
              The token stops working {WHEN_CHANGED} Alerts stay.
            </p>
          </Action>
        )}
      </QuickActions>
    </>
  );
}

const SEEN_IN: Readonly<Record<string, string>> = { tls: "TLS", http: "HTTP", quic: "QUIC" };

/** What a `blocked_name_reached` alert tells beside its summary. */
export function BlockedNameReachedSection({ alert, go }: Readonly<{ alert: Alert; go: Go }>) {
  const d = asRecord(alert.details);
  const text = (key: string) => {
    const value = strField(d, key);
    return value === undefined ? undefined : escapeControl(value);
  };
  const server = text("server");
  const port = typeof d.port === "number" ? d.port : undefined;
  const seenIn = strField(d, "seen_in");
  const last = strField(d, "last");
  const bundle = strField(d, "bundle");
  return (
    <>
      <Section title="The connection">
        <FactList
          rows={[
            { label: "Name", value: text("name") },
            { label: "Device", value: text("device") },
            { label: "From", value: text("source_addr") },
            { label: "Server", value: server && port !== undefined ? `${server}, port ${port}` : server },
            { label: "Seen in", value: seenIn ? (SEEN_IN[seenIn] ?? escapeControl(seenIn)) : undefined },
            { label: "Latest connection", value: last ? timestamp(last) : undefined },
            { label: "Blocked by", value: text("key") },
            { label: "Profile", value: text("profile") },
            { label: "Reported by", value: strField(d, "source") === "sensor" ? "Network sensor" : text("source") },
          ]}
        />
        <p>
          The device got through although Picket blocks the name for it, usually because the server&apos;s address is open
          for another name. Allowing the name ends this alert once it is resolved. Otherwise another connection opens it
          again, usually within an hour.
        </p>
        <p>{AFTER_A_CHANGE}</p>
      </Section>
      {bundle && (
        <Section title="Blocking bundle">
          <LinkRow go={go} page="bundles" id={bundle} label={escapeControl(bundle)} meta="Bundle" />
        </Section>
      )}
    </>
  );
}
