import { Activity, ArrowUpRight, Bell, Router, Server } from "lucide-react";
import { errorMessage } from "@/api/errors";
import type { ConnectionState } from "@/api/events";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { escapeControl } from "@/lib/text";
import {
  AlertIcon,
  FactList,
  LinkRow,
  Note,
  State,
  type AlertSeverity,
} from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { relativeTime } from "../../console/time";
import { useLiveSession } from "./provider";

function asSeverity(s: string): AlertSeverity {
  if (s === "critical" || s === "warning" || s === "info") return s;
  return "info";
}

function connectionTone(connection: ConnectionState): string {
  if (connection === "open") return "green";
  if (connection === "connecting") return "amber";
  return "red";
}

function connectionLabel(connection: ConnectionState): string {
  if (connection === "open") return "Connected";
  if (connection === "connecting") return "Connecting";
  return "Disconnected";
}

function CoreIdentityCard({ go }: { go: Go }) {
  const { identity, identityQuery, connection } = useLiveSession();
  const versionText = identity ? escapeControl(identity.version) : "Loading…";
  const instanceText = identity ? escapeControl(identity.instance_id) : "—";

  return (
    <section className="live-card">
      <h2>
        <Server size={16} />
        Picket Core
      </h2>
      {identityQuery.error && !identity ? (
        <Note severity="critical" title="Could not load Core identity">
          <p>{errorMessage(identityQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void identityQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      ) : (
        <>
          {identityQuery.error && (
            <Note
              severity="warning"
              title="Could not refresh Core identity"
              action={
                <button type="button" className="text-link" onClick={() => void identityQuery.refetch()}>
                  Retry
                </button>
              }
            >
              <p>{errorMessage(identityQuery.error)}</p>
            </Note>
          )}
          <FactList
            rows={[
              { label: "Version", value: versionText },
              {
                label: "Live events",
                value: (
                  <State key="conn" tone={connectionTone(connection)}>
                    {connectionLabel(connection)}
                  </State>
                ),
              },
              { label: "Instance ID", value: instanceText },
            ]}
          />
        </>
      )}
      <div className="live-banner-actions">
        <a className="text-link" {...go.link("admin")}>
          Administration <ArrowUpRight size={14} />
        </a>
        <a className="text-link" {...go.link("diagnostics", "core")}>
          Core logs <ArrowUpRight size={14} />
        </a>
      </div>
    </section>
  );
}

function OpenAlertsCard({ go }: { go: Go }) {
  const alertsQuery = useOpenAlerts();
  const openAlerts = alertsQuery.data ?? [];

  function renderBody() {
    if (alertsQuery.error && !alertsQuery.data) {
      return (
        <Note severity="critical" title="Could not load open alerts">
          <p>{errorMessage(alertsQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void alertsQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      );
    }
    if (alertsQuery.isPending) return <p>Loading open alerts…</p>;
    return (
      <>
        {alertsQuery.error && (
          <Note
            severity="warning"
            title="Could not refresh open alerts"
            action={
              <button type="button" className="text-link" onClick={() => void alertsQuery.refetch()}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(alertsQuery.error)}</p>
          </Note>
        )}
        {openAlerts.length === 0 ? (
          <p>No open alerts.</p>
        ) : (
          <>
            {openAlerts.slice(0, 6).map((a) => (
              <LinkRow
                key={a.id}
                go={go}
                page="alerts"
                id={String(a.id)}
                label={escapeControl(a.title)}
                meta={relativeTime(a.last_seen, undefined, { inline: true })}
                icon={<AlertIcon severity={asSeverity(a.severity)} state={a.state} size={16} />}
              />
            ))}
            <div className="live-banner-actions">
              <a className="text-link" {...go.link("alerts")}>
                View all alerts <ArrowUpRight size={14} />
              </a>
            </div>
          </>
        )}
      </>
    );
  }

  return (
    <section className="live-card">
      <h2>
        <Bell size={16} />
        Open alerts ({alertsQuery.isPending ? "…" : fmt(openAlerts.length)})
      </h2>
      {renderBody()}
    </section>
  );
}

function GatewaysCard({ go }: { go: Go }) {
  const edgesQuery = useEdges();
  const edges = edgesQuery.data ?? [];
  const onlineEdges = edges.filter((e) => e.status?.online).length;

  function renderBody() {
    if (edgesQuery.error && !edgesQuery.data) {
      return (
        <Note severity="critical" title="Could not load gateways">
          <p>{errorMessage(edgesQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void edgesQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      );
    }
    if (edgesQuery.isPending) return <p>Loading gateways…</p>;
    return (
      <>
        {edgesQuery.error && (
          <Note
            severity="warning"
            title="Could not refresh gateways"
            action={
              <button type="button" className="text-link" onClick={() => void edgesQuery.refetch()}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(edgesQuery.error)}</p>
          </Note>
        )}
        {edges.length === 0 ? (
          <p>No gateways registered.</p>
        ) : (
          edges.slice(0, 6).map((e) => {
            const id = e.id ?? "";
            const statusText = e.status?.online ? "Online" : "Offline";
            return (
              <LinkRow
                key={id}
                go={go}
                page="unifi"
                id={id}
                label={escapeControl(e.name || id)}
                meta={statusText}
                icon={<Router size={16} />}
              />
            );
          })
        )}
      </>
    );
  }

  return (
    <section className="live-card">
      <h2>
        <Router size={16} />
        Gateways ({edgesQuery.isPending ? "…" : `${fmt(onlineEdges)} / ${fmt(edges.length)} online`})
      </h2>
      {renderBody()}
    </section>
  );
}

export function LiveOverview({ go }: { go: Go }) {
  return (
    <div className="live-scroll">
      <div className="live-card-grid">
        <CoreIdentityCard go={go} />
        <OpenAlertsCard go={go} />
        <GatewaysCard go={go} />
        <section className="live-card">
          <h2>
            <Activity size={16} />
            DNS telemetry
          </h2>
          <p>
            Live query charts and top-domain telemetry are not connected yet. No sample data is shown in the live
            console.
          </p>
        </section>
      </div>
    </div>
  );
}
