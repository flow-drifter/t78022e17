import { timestamp } from "./time";
import { escapeControl } from "../src/lib/text";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Clock, Download, Funnel, FingerprintPattern, KeyRound, Search } from "lucide-react";
import { CopyValue } from "./copy";
import { PROCESSES, SEVERITIES, WINDOWS, WINDOW_SECONDS } from "../src/features/diagnostics/search";
import { InlineEdit } from "./actions";
import type { DetailProps } from "./inventory";
import { saveFile } from "./recovery";
import { alertTone, Choice, GatewayLabel, SettingInput, InheritedField, Pop, Toggle, editMark } from "./shared";
import { capitalise, DataTable, FilterPanel, limit, toggle, type FilterGroup, type Selections } from "./table";

type Context = Pick<DetailProps, "demo" | "data" | "changed" | "go">;
const blank = { current: "", password: "", repeat: "" };

export function Administration({ ctx }: { ctx: Context }) {
  const { data, demo, changed } = ctx;
  const [fields, setFields] = useState(blank);
  const { idle, lifetime, changedAt } = demo.access;
  const [minutes, setMinutes] = useState({ idle: String(idle), lifetime: String(lifetime) });
  function changePassword() {
    if (!fields.current) throw Error("Enter the current password.");
    if (fields.password !== fields.repeat) throw Error("The new passwords don’t match.");
    if (fields.password === fields.current) throw Error("Choose a different password.");
    if (new TextEncoder().encode(fields.password).length > 1024) throw Error("Use at most 1,024 bytes.");
    setFields(blank);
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
        <p>Use made-up passwords. This preview discards them and keeps you signed in.</p>
        {changedAt > 0 && <small>Last simulated change · {timestamp(changedAt)}</small>}
        <InlineEdit
          dirty={Object.values(fields).some(Boolean)}
          cancel={() => setFields(blank)}
          apply={changePassword}
          submit="Change password"
        >
          {(
            [
              ["current", "Current password"],
              ["password", "New password"],
              ["repeat", "Confirm new password"],
            ] as const
          ).map(([key, label]) => (
            <label className="field" key={key}>
              {label}
              <input
                type="password"
                autoComplete="new-password"
                required
                value={fields[key]}
                onChange={(e) => setFields({ ...fields, [key]: e.target.value })}
              />
            </label>
          ))}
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
            if (+minutes.lifetime < +minutes.idle) throw Error("Maximum session length must cover the idle timeout.");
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

export function Diagnostics({ ctx, source = "core", search }: { ctx: Context; source?: string; search: string }) {
  const { demo, data, go } = ctx;
  const edge = data.edges.find((e) => e.id === source);
  const [range, setRange] = useState<string>("24h");
  const [term, setTerm] = useState(search);
  const [selected, setSelected] = useState<Selections>({});
  const { severity: levels = [], component: components = [] } = selected;
  const [offset, setOffset] = useState(0);
  const [follow, setFollow] = useState(false);
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!follow) return;
    const timer = window.setInterval(() => setNow(Date.now()), 5000);
    return () => window.clearInterval(timer);
  }, [follow]);
  const offline = source !== "core" && !edge?.online;
  const records = useMemo(() => {
    if (offline) return [];
    const since = now - WINDOW_SECONDS[range as keyof typeof WINDOW_SECONDS] * 1000;
    // Core supplies a module per line. Each gateway process has its own log.
    if (source === "core") return demo.logs(source, "edge", since);
    return PROCESSES.flatMap((process) =>
      demo.logs(source, process, since).map((line) => ({
        ...line,
        id: process + "/" + line.id,
        target: capitalise(process),
      })),
    ).sort((a, b) => b.at.localeCompare(a.at));
  }, [demo, offline, source, now, range]);
  // Keep a selection visible if its last entry ages out of the time window.
  const targets = edge
    ? PROCESSES.map(capitalise)
    : [...new Set([...components, ...records.map((line) => line.target).filter(Boolean)])].sort();
  const groups: FilterGroup[] = [
    { kind: "severity", options: SEVERITIES.map((id) => ({ id, label: capitalise(id), text: id })) },
    { kind: "component", options: targets.map((id) => ({ id, label: escapeControl(id), text: id })) },
  ];
  const needle = term.trim().toLowerCase();
  const rows = records.filter(
    (l) =>
      (!levels.length || levels.includes(l.severity)) &&
      (!components.length || components.includes(l.target)) &&
      [l.text, l.target, l.severity].some((part) => part.toLowerCase().includes(needle)),
  );
  const start = offset >= rows.length ? 0 : offset;
  const scroll = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (scroll.current) scroll.current.scrollTop = 0;
  }, [start, range, selected, term, now]);
  function download() {
    // Export only the demo API’s redacted log lines, never the search or configuration.
    saveFile(
      "picket-logs.txt",
      rows.map((l) => [l.at, l.severity, l.target, l.text].filter(Boolean).join(" ")).join("\n"),
      "text/plain",
    );
  }
  return (
    <>
      <div className="log-tools">
        <Choice
          label="Log source"
          value={source}
          options={[
            ["core", "Picket Core"],
            ...data.edges.map((e) => [e.id, <GatewayLabel key={e.id} data={data} edge={e.id} />] as [string, React.ReactNode]),
          ]}
          onChange={(id) => go("diagnostics", id)}
        />
        {!offline && (
          <>
            <Choice
              label="Log range"
              value={range}
              options={WINDOWS.map((w) => [w, "Last " + w])}
              onChange={(r) => {
                setRange(r);
                setNow(Date.now());
                setOffset(0);
              }}
            />
            <Toggle
              label="Follow"
              value={follow}
              onChange={(next) => {
                setFollow(next);
                if (next) {
                  setNow(Date.now());
                  setOffset(0);
                }
              }}
            />
            <label className="source-search">
              <Search />
              <input
                type="search"
                aria-label="Search logs"
                placeholder="Search logs"
                value={term}
                onChange={(e) => {
                  setTerm(e.target.value);
                  setOffset(0);
                }}
              />
            </label>
            <Pop label="Filter" active={!!levels.length || !!components.length} buttonClass="tool" trigger={<Funnel size={16} />}>
              <FilterPanel
                groups={groups}
                selected={selected}
                onChange={(kind, id) => {
                  setSelected({ ...selected, [kind]: toggle(selected[kind] ?? [], id) });
                  setOffset(0);
                }}
                clear={() => {
                  setSelected({});
                  setOffset(0);
                }}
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
      {offline ? (
        <div className="log-empty">
          Gateway logs are unavailable while disconnected.{" "}
          <a className="text-link" {...go.link("diagnostics", "core", source)}>
            Search Core logs
          </a>
        </div>
      ) : (
        <div className="grid-scroll" ref={scroll}>
          <DataTable
            label="Diagnostic logs"
            className="log-lines"
            count={rows.length}
            total={records.length}
            start={start}
            setPage={(n) => {
              setFollow(false);
              setOffset(n);
            }}
            noun={rows.length === 1 ? "entry" : "entries"}
            empty={<p className="log-empty">No matching log entries.</p>}
          >
            <thead>
              <tr>
                <th>Date and time</th>
                <th>Severity</th>
                <th>Message</th>
              </tr>
            </thead>
            <tbody>
              {rows.slice(start, start + limit).map((l) => (
                <tr key={l.id}>
                  <td>{timestamp(l.at)}</td>
                  <td className={logTone[l.severity]}>{capitalise(l.severity)}</td>
                  <td>
                    {escapeControl(l.text)}
                    {l.target && <small>{escapeControl(l.target)}</small>}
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
