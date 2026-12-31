import { nextTimeRowIndex, timestamp } from "./time";
import { LOG_AREAS, componentLabel, componentsIn, pluginComponent } from "../src/lib/log-components";
import { moduleChoices, moduleLabel } from "../src/lib/plugins";
import { escapeControl, escapeControlKeepLines } from "../src/lib/text";
import { hasControlCharacter, PASSWORD_CONTROL_HINT, validateNewPassword } from "../src/lib/password";
import { Fragment, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Server, Clock, Clock3, Download, Funnel, FingerprintPattern, KeyRound, X } from "lucide-react";
import { coreHosts, corePortDefaults, isDnsLabel } from "./model";
import { CopyValue } from "./copy";
import {
  PROCESSES,
  SEVERITIES,
  WINDOWS,
  WINDOW_SECONDS,
  diagWindowLabel,
  type DiagWindow,
} from "../src/features/diagnostics/search";
import { diagEdgeRouteId, diagSourceRouteId, parseDiagSourceId } from "./routes";
import { InlineEdit } from "./actions";
import type { DetailProps } from "./inventory";
import { saveFile } from "./recovery";
import { alertTone, Choice, GatewayLabel, ListSearch, Note, SettingLabel, SettingInput, InheritedField, Pop, Toggle, editMark } from "./shared";
import { capitalise, DataTable, FilterPanel, limit, tablePane, toggle, type FilterGroup, type Selections } from "./table";

type Context = Pick<DetailProps, "demo" | "data" | "changed" | "go">;
const blank = { current: "", password: "", repeat: "" };

export const corePorts = [
  ["web", "Administration port", corePortDefaults.web, "The HTTPS port for the console and its API."],
  ["downloads", "Downloads port", corePortDefaults.downloads, "Used by list subscriptions, browser downloads and LAN CA certificates. Update subscriptions if this changes."],
  ["edge_api", "Gateway connection port", corePortDefaults.edge_api, "The port on Core that Picket edges connect to. Existing gateways must be pointed to the new port."],
] as const;

export const accessFields = ["HTTPS certificate", "Core hostnames", "Encrypted DNS hostname"] as const;

function Access({ ctx }: Readonly<{ ctx: Context }>) {
  const { web, edge_dns } = ctx.data.settings.settings;
  const saved = {
    tls: web?.tls ?? "managed", names: web?.names?.join(", ") ?? "",
    cert: web?.cert_file ?? "", key: web?.key_file ?? "",
    dns: edge_dns?.name ?? "",
  };
  const [draft, setDraft] = useState<Partial<typeof saved>>({});
  const values = { ...saved, ...draft };
  const files = values.tls === "file";
  const zones = ctx.demo.ca.zones;
  const defaultHost = coreHosts([], zones)[0];
  function host(raw: string) {
    const name = raw.trim().toLowerCase().replace(/\.$/, "");
    if (name.length > 253 || !name.split(".").every(isDnsLabel) || !zones.some((z) => name.endsWith("." + z)))
      throw new Error("Use a hostname under a permitted LAN CA zone (" + zones.join(", ") + ").");
    return name;
  }
  function apply() {
    const names = [...new Set(values.names.split(/[\s,]+/).filter(Boolean).map(host))];
    const dns = values.dns.trim() ? host(values.dns) : "";
    const hosts = coreHosts(names, zones);
    if (dns && (zones.includes(dns) || hosts.some((name) => name === dns || name.slice(name.indexOf(".") + 1) === dns)))
      throw new Error("Choose a separate DNS hostname whose wildcard certificate cannot cover Core.");
    if (files && (!values.cert.trim() || !values.key.trim() || values.cert.trim() === values.key.trim()))
      throw new Error("Enter separate certificate and private key file paths on Core.");
    const webPatch = {
      ...(values.names !== saved.names && { names }),
      ...(values.tls !== saved.tls && { tls: values.tls }),
      ...((files || saved.tls === "file") && {
        cert_file: files ? values.cert.trim() : null, key_file: files ? values.key.trim() : null,
      }),
    };
    ctx.demo.saveSettings({
      ...(Object.keys(webPatch).length && { web: webPatch }),
      ...(values.dns !== saved.dns && { edge_dns: { name: dns } }),
    }, ctx.data.safety);
    setDraft({});
    ctx.changed("Changes saved");
  }
  function input(key: Exclude<keyof typeof saved, "tls">, label: string, help: string, placeholder: string) {
    return <div className="field">
      <SettingLabel label={label} help={help} />
      <input aria-label={label} value={values[key]} placeholder={placeholder} spellCheck={false}
        required={key === "cert" || key === "key"} {...editMark(values[key] !== saved[key])}
        onChange={(e) => setDraft({ ...draft, [key]: e.target.value })} />
    </div>;
  }
  const dirty = (Object.keys(draft) as (keyof typeof saved)[]).some((k) =>
    (files || (k !== "cert" && k !== "key")) && values[k] !== saved[k]);
  return <section className="access-fields">
    <h2><Server size={16} />HTTPS and DNS</h2>
    <InlineEdit dirty={dirty} cancel={() => setDraft({})} apply={apply}>
      <div className="field">
        <SettingLabel label={accessFields[0]} help="Core uses this certificate for administration, downloads and HTTPS metrics. Certificate changes take effect after restart." />
        <Choice label={accessFields[0]} value={values.tls} options={[{ value: "managed", label: "Managed by LAN CA" }, { value: "file", label: "Certificate files on Core" }]}
          onChange={(tls) => setDraft({ ...draft, tls: tls === "file" ? "file" : "managed" })} />
      </div>
      {files && <>
        {input("cert", "Certificate file", "Path to the PEM certificate chain on Core.", "/etc/picket/cert.pem")}
        {input("key", "Private key file", "Enter only the path. Never paste the private key.", "/etc/picket/key.pem")}
        <p>The demo cannot check files on Core. Check both paths before restarting.</p>
      </>}
      {input("names", accessFields[1], "Separate names with commas. Use names under a permitted LAN CA zone. The first is used for the console and gateways.", defaultHost)}
      {values.names !== saved.names && <Note severity="warning" title="Check access before saving">
        {values.names.trim() ? "Core will only accept requests for the configured names." : <>The console goes back to <strong>{defaultHost}</strong>.</>}{" "}
        Make sure the new address resolves and is covered by the certificate.
      </Note>}
      {input("dns", accessFields[2], "All gateways share this name under a permitted LAN CA zone. Leave blank to turn off DoH and DoT.", "Off")}
      {saved.dns && !values.dns.trim() && <Note severity="warning" title="Encrypted DNS will turn off">
        Devices using DoH or DoT and temporary access through the extension will stop working.
      </Note>}
    </InlineEdit>
  </section>;
}

function CorePorts({ ctx }: Readonly<{ ctx: Context }>) {
  const { settings } = ctx.data.settings;
  const [draft, setDraft] = useState<Record<string, string>>({});
  const current = (key: typeof corePorts[number][0]) => String(settings[key]?.port);
  const [openedAt] = useState(ctx.data.adminUrl);
  const url = new URL(ctx.data.adminUrl);
  const port = Number(draft.web ?? current("web"));
  const valid = Number.isInteger(port) && port > 0 && port <= 65535
    && port !== Number(draft.downloads ?? current("downloads"))
    && port !== Number(draft.edge_api ?? current("edge_api"))
    && !(settings.metrics?.enabled && port === settings.metrics.port);
  if (valid) url.port = String(port);
  return (
    <section>
      <h2><Server size={16} />Core ports</h2>
      <p>Port changes take effect after Core restarts. This demo only updates the example URLs.</p>
      <InlineEdit dirty={corePorts.some(([key]) => draft[key] !== undefined && draft[key] !== current(key))} cancel={() => setDraft({})} apply={() => {
        const patch: Record<string, { port: number | null }> = {};
        for (const [key, , base] of corePorts) {
          const port = draft[key];
          if (port !== undefined && port !== current(key)) patch[key] = { port: +port === base ? null : +port };
        }
        ctx.demo.saveSettings(patch, ctx.data.safety);
        setDraft({});
        ctx.changed("Changes saved");
      }}>
        {corePorts.map(([key, label, base, help]) => {
          const value = draft[key] ?? current(key);
          function update(next: string) {
            setDraft({ ...draft, [key]: next });
          }
          return (
            <Fragment key={key}>
              <InheritedField inline label={label} help={help} baseline={String(base)}
                reset={+value === base ? undefined : () => update(String(base))}>
                <SettingInput aria-label={label} type="number" required min={1} max={65535}
                  value={value} {...editMark(value !== current(key))} onChange={(e) => update(e.target.value)} />
              </InheritedField>
              {key === "web" && valid && url.origin !== openedAt && (
                <Note title="New console address">
                  After Core restarts, use this address to sign in.
                  <div className="subscription">
                    <CopyValue key={url.origin} label="Copy new console URL" value={url.origin} />
                  </div>
                </Note>
              )}
              {key === "edge_api" && value !== current(key) && <p>Update existing gateways to use this port when Core restarts.</p>}
            </Fragment>
          );
        })}
      </InlineEdit>
    </section>
  );
}

export function Administration({ ctx }: Readonly<{ ctx: Context }>) {
  const { data, demo, changed } = ctx;
  const simNoteId = useId();
  const [fields, setFields] = useState(blank);
  const [pasteError, setPasteError] = useState("");
  const { idle, lifetime, changedAt } = demo.access;
  const [minutes, setMinutes] = useState({ idle: String(idle), lifetime: String(lifetime) });
  function changePassword() {
    if (!fields.current) throw new Error("Enter the current password.");
    const problem = validateNewPassword(fields.password);
    if (problem) throw new Error(problem);
    if (fields.password !== fields.repeat) throw new Error("The new passwords don’t match.");
    setFields(blank);
    setPasteError("");
    demo.access.changedAt = Date.now();
    changed("Password change simulated");
  }
  return (
    <div className="browser-integration admin-page administration">
      <section>
        <h2>
          <KeyRound size={16} />
          Admin password
        </h2>
        <p id={simNoteId}>Use made-up passwords. This preview discards them and keeps you signed in.</p>
        {changedAt > 0 && <small>Last simulated change · {timestamp(changedAt)}</small>}
        <InlineEdit
          dirty={Object.values(fields).some(Boolean)}
          cancel={() => { setFields(blank); setPasteError(""); }}
          submitDisabled={!!pasteError}
          apply={changePassword}
          submit="Change password"
        >
          {(
            [
              ["current", "Current password", "current-password", "demo-current-password"],
              ["password", "New password", "new-password", "demo-new-password"],
              ["repeat", "Confirm new password", "new-password", "demo-confirm-password"],
            ] as const
          ).map(([key, label, autoComplete, fieldName]) => (
            <label className="field" key={key}>
              {label}
              <input
                type="password"
                name={fieldName}
                autoComplete={autoComplete}
                aria-describedby={simNoteId}
                value={fields[key]}
                onPaste={(e) => {
                  // Password inputs can silently remove line breaks before onChange.
                  if (key === "current" || !hasControlCharacter(e.clipboardData.getData("text/plain"))) return;
                  e.preventDefault();
                  setPasteError(key);
                }}
                onChange={(e) => {
                  if (key === pasteError) setPasteError("");
                  setFields({ ...fields, [key]: e.target.value });
                }}
              />
            </label>
          ))}
          {pasteError && <Note severity="warning" title="Password not pasted">{PASSWORD_CONTROL_HINT}</Note>}
        </InlineEdit>
      </section>
      <section>
        <h2>
          <Clock size={16} />
          Session limits
        </h2>
        <p>Sign out at the first limit reached. The preview saves these limits without timing you out.</p>
        <InlineEdit
          dirty={minutes.idle !== String(idle) || minutes.lifetime !== String(lifetime)}
          cancel={() => setMinutes({ idle: String(idle), lifetime: String(lifetime) })}
          apply={() => {
            if (+minutes.lifetime < +minutes.idle) throw new Error("Maximum session length must cover the idle timeout.");
            demo.access.idle = +minutes.idle;
            demo.access.lifetime = +minutes.lifetime;
            setMinutes({ idle: String(+minutes.idle), lifetime: String(+minutes.lifetime) });
            changed("Changes saved");
          }}
        >
          {(
            [
              ["idle", "Idle timeout (minutes)", 60, 10080],
              ["lifetime", "Maximum session (minutes)", 720, 43200],
            ] as const
          ).map(([key, label, base, max]) => (
            <InheritedField
              inline
              key={key}
              label={label}
              help={key === "idle"
                ? "Sign out after this many minutes without activity."
                : "Require a new sign-in after this many minutes, even during active use."}
              baseline={String(base)}
              reset={minutes[key] !== String(base) ? () => setMinutes({ ...minutes, [key]: String(base) }) : undefined}
            >
              <SettingInput
                aria-label={label}
                required
                type="number"
                min={5}
                max={max}
                value={minutes[key]}
                {...editMark(minutes[key] !== String(demo.access[key]))}
                onChange={(e) => setMinutes({ ...minutes, [key]: e.target.value })}
              />
            </InheritedField>
          ))}
        </InlineEdit>
      </section>
      <Access ctx={ctx} />
      <CorePorts ctx={ctx} />
      <section>
        <h2>
          <FingerprintPattern size={16} />
          Instance identity
        </h2>
        {(
          [
            ["Instance ID", data.identity.instance_id],
            ["Core fingerprint", data.identity.fingerprint],
          ] as const
        ).map(([name, value]) => (
          <div key={name} className="subscription">
            <small>{name}</small>
            <CopyValue label={"Copy " + name} value={value} />
          </div>
        ))}
        <details className="settings-group">
          <summary>Release verification keys</summary>
          {!data.settings.release_keys.length && <p>The demo has no release keys. Core lists the public keys it checks updates against here.</p>}
          {data.settings.release_keys.map((key) => (
            <div className="subscription" key={key}>
              <CopyValue label="Copy public key" value={key} />
            </div>
          ))}
        </details>
      </section>
    </div>
  );
}

const logTone = {
  error: alertTone.critical,
  warn: alertTone.warning,
  info: alertTone.info,
  debug: "muted",
  trace: "muted",
};

const gapReasons = {
  dropped: "Older entries are no longer available.",
  restarted: "Entries from before the restart are no longer available.",
  removed: "Older entries have expired under the retention policy.",
  unreadable: "The gateway could not read a diagnostic file.",
};

type DiagnosticsChoice = { search?: string; logs?: string; filters?: Selections; listPage?: number };

/** Its source, range, filters and page are the address's. Only Follow isn't in it. */
export function Diagnostics({ ctx, source = "core", search, since, filters: selected = {}, page = 1, choose, openSource }: Readonly<{
  ctx: Context;
  source?: string;
  search: string;
  since?: string;
  filters?: Selections;
  page?: number;
  choose: (next: DiagnosticsChoice) => void;
  openSource: (id: string) => void;
}>) {
  const { demo, data, go } = ctx;
  const sourceRef = useMemo(() => parseDiagSourceId(source), [source]);
  const sourceValue = diagSourceRouteId(sourceRef);
  const edge = sourceRef.kind === "edge" ? data.edges.find((e) => e.id === sourceRef.id) : undefined;
  const range: DiagWindow = WINDOWS.find((w) => w === since) ?? "24h";
  const { severity: levels = [], component: chosenComponents = [] } = selected;
  const isCore = sourceRef.kind === "core";
  // An address can name what this version doesn't know.
  const components = isCore ? componentsIn(chosenComponents.join(",")) : chosenComponents;
  const pluginLabels = new Map(moduleChoices(data.plugins.map((p) => ({ id: p.module, name: p.name, plugin: true }))).map((c) => [c.value, c.label]));
  const pluginLabel = (module: string) => pluginLabels.get(module) ?? escapeControl(moduleLabel(module, true));
  const labelOf = (component: string) => (isCore ? componentLabel(component, pluginLabel) : escapeControl(component));
  const offset = (page - 1) * limit;
  const [follow, setFollow] = useState(false);
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!follow) return;
    const timer = window.setInterval(() => setNow(Date.now()), 5000);
    return () => window.clearInterval(timer);
  }, [follow]);
  const offline = sourceRef.kind === "edge" && !edge?.online;
  const { records, gaps } = useMemo(() => {
    if (offline) return { records: [], gaps: [] };
    const since = range === "all" ? null : now - WINDOW_SECONDS[range] * 1000;
    // Core sorts its lines into areas and plugins. Each gateway process has its own log.
    const logs = (sourceRef.kind === "core" ? ["edge"] : PROCESSES).map((process) => {
      const { records, gaps } = demo.logs(sourceRef, process, since);
      const component = sourceRef.kind === "core" ? "" : capitalise(process);
      return {
        records: records.map((line) =>
          component
            ? { ...line, target: component, component }
            : { ...line, component: line.plugin ? pluginComponent(line.plugin) : (line.area ?? "") },
        ),
        gaps: Array.from(gaps, (reason) => ({ component, reason })),
      };
    });
    return {
      records: logs.flatMap((log) => log.records).sort((a, b) => b.at.localeCompare(a.at)),
      gaps: logs.flatMap((log) => log.gaps),
    };
  }, [demo, offline, sourceRef, now, range]);
  const missing = gaps.filter((g) => !g.component || !components.length || components.includes(g.component));
  // A chosen plugin can have been removed: its lines are still there.
  const offered = isCore
    ? [...new Set([...Object.keys(LOG_AREAS), ...data.plugins.map((p) => pluginComponent(p.module)), ...components])]
    : PROCESSES.map(capitalise);
  const groups: FilterGroup[] = [
    { kind: "severity", options: SEVERITIES.map((id) => ({ id, label: capitalise(id), text: id })) },
    { kind: "component", options: offered.map((id) => ({ id, label: labelOf(id), text: labelOf(id) })) },
  ];
  const needle = search.trim().toLowerCase();
  const rows = records.filter(
    (l) =>
      (!levels.length || levels.includes(l.severity)) &&
      (!components.length || components.includes(l.component)) &&
      [l.text, l.target, l.severity].some((part) => part.toLowerCase().includes(needle)),
  );
  const start = offset >= rows.length ? 0 : offset;
  const visibleRows = rows.slice(start, start + limit);
  // Another search or page starts again at its first row.
  const view = JSON.stringify([start, range, selected, needle]);
  const [activeTime, setActiveTime] = useState({ view, row: 0 });
  const focusedTimeRow = activeTime.view === view ? Math.min(activeTime.row, Math.max(0, visibleRows.length - 1)) : 0;
  const setActiveTimeRow = (row: number) => setActiveTime({ view, row });
  const chosen = [...levels.map(capitalise), ...components.map(labelOf)];
  const clearFilters = () => choose({ filters: undefined });
  const toggleFilter = (kind: FilterGroup["kind"], id: string) => choose({ filters: { ...selected, [kind]: toggle(selected[kind] ?? [], id) } });
  const scroll = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const pane = tablePane(scroll.current);
    if (pane) pane.scrollTop = 0;
  }, [view, now]);
  function download() {
    // Export only the demo API’s redacted log lines, never the search or configuration.
    saveFile(
      "picket-logs.txt",
      rows.map((l) => [l.at, l.severity, l.plugin ? l.component : l.target, l.text].filter(Boolean).join(" ")).join("\n"),
      "text/plain",
    );
  }
  const entryNoun = rows.length === 1 ? "entry" : "entries";
  const emptyText = missing.length ? "No matches in the available entries." : "No matching log entries.";
  return (
    <>
      <div className="page-heading">
        <h1>Diagnostics</h1>
        {!offline && (
          <Toggle
            label="Follow"
            value={follow}
            onChange={(next) => {
              setFollow(next);
              if (next) {
                setNow(Date.now());
                choose({});
              }
            }}
          />
        )}
        <Choice
          small
          icon={Clock3}
          label="Log range"
          value={range}
          options={WINDOWS.map((w) => ({ value: w, label: diagWindowLabel(w) }))}
          onChange={(r) => {
            setNow(Date.now());
            choose({ logs: r === "24h" ? undefined : r });
          }}
        />
      </div>
      <div className="log-tools">
        <Choice
          label="Log source"
          value={sourceValue}
          options={[
            { value: "core", label: "Picket Core" },
            ...data.edges.map((e) => ({ value: diagEdgeRouteId(e.id), label: <GatewayLabel data={data} edge={e.id} /> })),
          ]}
          onChange={openSource}
        />
        {!offline && (
          <>
            <ListSearch
              label="Search logs"
              value={search}
              onChange={(e) => choose({ search: e.target.value })}
            />
            <Pop label="Filter" triggerLabel={chosen.length ? "Filter, " + chosen.join(", ") : undefined} active={chosen.length > 0} buttonClass="tool" trigger={<Funnel size={16} />}>
              <FilterPanel
                groups={groups}
                selected={selected}
                onChange={toggleFilter}
                clear={clearFilters}
              />
            </Pop>
            <button
              className="tool"
              title="Download matching logs"
              aria-label="Download matching logs"
              disabled={!rows.length}
              onClick={download}
            >
              <Download size={16} />
            </button>
          </>
        )}
      </div>
      {!offline && chosen.length > 0 && (
        <div className="filter-chips">
          {(["severity", "component"] as const).flatMap((kind) => (selected[kind] ?? []).map((id) => {
            const label = kind === "severity" ? capitalise(id) : labelOf(id);
            return (
              <button
                key={kind + id}
                className="clear-filter"
                aria-label={"Clear filter " + label}
                onClick={() => toggleFilter(kind, id)}
              >
                {label}
                <X size={13} />
              </button>
            );
          }))}
        </div>
      )}
      {!!missing.length && (
        <output className="log-gap">
          <Note title={missing.every((g) => g.reason === "removed") ? "Log retention" : "Log availability"}>
            {[...new Set(missing.map((g) => g.reason))].map((reason) => <div key={reason}>{gapReasons[reason]}</div>)}
          </Note>
        </output>
      )}
      {offline ? (
        <div className="log-empty">
          Gateway logs are unavailable while disconnected.{" "}
          {edge && (
            <>
              <a className="text-link" {...go.link("unifi", edge.gatewayId)}>
                Open gateway
              </a>{" "}
              ·{" "}
            </>
          )}
          <a className="text-link" {...go.link("diagnostics", "core", sourceRef.id)}>
            Search Core logs
          </a>
        </div>
      ) : (
        <div className="grid-scroll page-table" ref={scroll}>
          <DataTable
            label="Diagnostic logs"
            className="log-lines"
            count={rows.length}
            total={records.length}
            start={start}
            setPage={(n) => {
              setFollow(false);
              choose({ listPage: n / limit + 1 });
            }}
            noun={entryNoun}
            empty={
              <p className="log-empty">
                {emptyText}{" "}
                {chosen.length > 0 && <button type="button" className="text-link" onClick={clearFilters}>Clear filters</button>}
              </p>
            }
          >
            <thead>
              <tr>
                <th scope="col">Date and time</th>
                <th scope="col">Severity</th>
                <th scope="col">Message</th>
              </tr>
            </thead>
            <tbody>
              {visibleRows.map((l, rowIndex) => (
                <tr key={l.id}>
                  <td>
                    {timestamp(l.at, undefined, {
                      tabIndex: rowIndex === focusedTimeRow ? 0 : -1,
                      onFocus: () => setActiveTimeRow(rowIndex),
                      onKeyDown(event) {
                        const targetIndex = nextTimeRowIndex(event.key, rowIndex, visibleRows.length);
                        if (targetIndex < 0 || targetIndex === rowIndex) return;
                        event.preventDefault();
                        setActiveTimeRow(targetIndex);
                        scroll.current?.querySelectorAll<HTMLButtonElement>("tbody .time-trigger")[targetIndex]?.focus();
                      },
                    })}
                  </td>
                  <td className={logTone[l.severity]}>{capitalise(l.severity)}</td>
                  <td>
                    {escapeControlKeepLines(l.text)}
                    {(l.plugin || l.target) && <small>{l.plugin ? pluginLabel(l.plugin) : escapeControl(l.target)}</small>}
                  </td>
                </tr>
              ))}
            </tbody>
          </DataTable>
        </div>
      )}
    </>
  );
}
