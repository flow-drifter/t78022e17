// "Find a setting" (DESIGN §2): type a name, choose it, and its page opens at the part it is in
// with the cursor on its control. A setting of a kind of object asks which one, unless that
// kind's page is open already or there is only one.
import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useLocation, useNavigate } from "@tanstack/react-router";
import { ChevronRightIcon } from "lucide-react";
import { ErrorState, LoadingState } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { qk, useEdges, useEntities } from "@/api/queries";
import { gateways, reportQuery } from "@/features/unifi/reports";
import { findSettings, holderAt, type FoundSetting, type Holder } from "./settings";

/** The most results listed: past it, another word narrows them faster than reading. */
const SHOWN = 30;

/** The rows under the search box: Down leaves the box for them, and the arrows move between them. */
function Rows({ label, children }: Readonly<{ label: string; children: React.ReactNode }>) {
  return (
    <ul aria-label={label} className="max-h-[min(26rem,60dvh)] space-y-0.5 overflow-y-auto">
      {children}
    </ul>
  );
}

function Row({ onClick, children }: Readonly<{ onClick: () => void; children: React.ReactNode }>) {
  return (
    <li>
      <button type="button" data-find-row onClick={onClick} className="flex w-full items-center gap-2 rounded-md px-3 py-2 text-left outline-none hover:bg-accent focus-visible:bg-accent focus-visible:ring-2 focus-visible:ring-ring">
        {children}
      </button>
    </li>
  );
}

function onArrows(e: React.KeyboardEvent<HTMLElement>) {
  if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
  const stops = [...e.currentTarget.querySelectorAll<HTMLElement>("input, [data-find-row]")];
  const to = stops[stops.indexOf(document.activeElement as HTMLElement) + (e.key === "ArrowDown" ? 1 : -1)];
  if (!to) return;
  e.preventDefault();
  to.focus();
}

interface Choice {
  id: string;
  name: string;
}

/** The objects that have the setting, read when one is to be chosen. */
function useChoices({ holder, fits }: FoundSetting & { holder: Holder }) {
  const edges = useEdges(undefined, holder.entity === "edges");
  const entities = useEntities(holder.entity === "edges" ? "profiles" : holder.entity, { enabled: holder.entity !== "edges" });
  const q = holder.entity === "edges" ? edges : entities;
  const list: { id?: string; name?: string; zone?: string }[] | undefined = q.data;
  return { error: q.error, refetch: q.refetch, choices: list?.filter((o) => fits?.(o) ?? true).map((o): Choice => ({ id: o.id ?? "", name: o.name || o.zone || o.id || "" })) };
}

/** Which object to open the setting on. The only one is opened at once. */
function ChooseObject({ setting, onChoose }: Readonly<{ setting: FoundSetting & { holder: Holder }; onChoose: (id: string) => void }>) {
  const { holder } = setting;
  const { choices, error, refetch } = useChoices(setting);
  const [typed, setTyped] = React.useState("");
  const only = choices?.length === 1 ? choices[0]?.id : undefined;
  const choose = React.useEffectEvent(onChoose);
  React.useEffect(() => {
    if (only !== undefined) choose(only);
  }, [only]);
  if (!choices) return error ? <ErrorState error={error} onRetry={() => void refetch()} /> : <LoadingState rows={3} />;
  if (choices.length === 0) return <p className="text-body text-muted-foreground">No {holder.one} has this setting yet.</p>;
  const wanted = typed.trim().toLowerCase();
  const shown = choices.filter((c) => `${c.name} ${c.id}`.toLowerCase().includes(wanted));
  return (
    <>
      <Input autoFocus aria-label={`Search ${holder.many.toLowerCase()}`} placeholder={`Which ${holder.one}?`} value={typed} onChange={(e) => setTyped(e.target.value)} onKeyDown={(e) => e.key === "Enter" && shown[0] && onChoose(shown[0].id)} autoComplete="off" spellCheck={false} />
      <Rows label={`${holder.many} with ${setting.label}`}>
        {shown.slice(0, SHOWN).map((c) => (
          <Row key={c.id} onClick={() => onChoose(c.id)}>
            <SafeText>{c.name}</SafeText>
            {c.name !== c.id && <span className="font-mono text-small text-muted-foreground"><SafeText>{c.id}</SafeText></span>}
          </Row>
        ))}
      </Rows>
      <More n={shown.length} none={`No ${holder.one} has that in its name.`} />
    </>
  );
}

/** What the list leaves out, and an empty list in words; heard as the typing changes it. */
function More({ n, none }: Readonly<{ n: number; none: string }>) {
  let text = "";
  if (n === 0) text = none;
  else if (n > SHOWN) text = `The first ${SHOWN} of ${n}. Type more to narrow them.`;
  return <output className="block px-3 text-small text-muted-foreground">{text}</output>;
}

export default function FindSettingDialog({ onClose }: Readonly<{ onClose: () => void }>) {
  const navigate = useNavigate();
  const here = holderAt(useLocation({ select: (l) => l.pathname }));
  const device = here && "device" in here ? here.device : undefined;
  const { data: reports = [] } = useQuery({ ...reportQuery(true), enabled: device !== undefined });
  // The object that is open: for a UniFi device, its edge once the devices are read.
  const hereId = here && "id" in here ? here.id : reports.find((d) => d.id === device)?.edge;
  const isOpen = device === undefined || (hereId !== undefined && gateways(reports).get(hereId)?.id === device);
  // The open object, as its page read it: whether it has a setting.
  const qc = useQueryClient();
  const current = here && hereId !== undefined && here.holder.entity !== "edges" ? qc.getQueryData(qk.entity(here.holder.entity, hereId)) : undefined;
  const [typed, setTyped] = React.useState("");
  const [asking, setAsking] = React.useState<(FoundSetting & { holder: Holder }) | null>(null);
  const found = findSettings(typed, here?.holder);
  // What has the focus when the search opens gets it back, unless a setting is chosen.
  const [opener] = React.useState(() => document.activeElement as HTMLElement | null);
  const chosen = React.useRef(false);
  const open = (s: FoundSetting, id?: string) => {
    chosen.current = true;
    onClose();
    // The page starts at its top, as any other; from there its form scrolls to the setting, which the router's own reset would undo.
    window.scrollTo(0, 0);
    const to = s.holder ? s.holder.to : "/settings";
    const params = s.holder && id !== undefined ? { [s.holder.param]: id } : {};
    // The object that is open stays at its own address: leaving it for another would ask about its draft.
    const stay = s.holder !== null && s.holder === here?.holder && id === hereId && isOpen;
    void navigate({ resetScroll: false, to: stay ? "." : to, params: (stay ? true : params) as never, search: s.search as never, state: { field: s.path } });
  };
  const choose = (s: FoundSetting) => {
    if (s.holder === null) open(s);
    else if (here?.holder === s.holder && hereId !== undefined && (!current || (s.fits?.(current) ?? true))) open(s, hereId);
    else setAsking({ ...s, holder: s.holder });
  };
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="top-[10dvh] translate-y-0 sm:max-w-xl" onKeyDown={onArrows} data-slot="find-setting"
        onCloseAutoFocus={(e) => {
          e.preventDefault();
          if (!chosen.current) opener?.focus();
        }}
      >
        <DialogHeader>
          <DialogTitle>{asking ? `${asking.label}: which ${asking.holder.one}?` : "Find a setting"}</DialogTitle>
          <DialogDescription>{asking ? "Each has its own value." : "By its name, where it is, or what it does."}</DialogDescription>
        </DialogHeader>
        {asking ? (
          <ChooseObject setting={asking} onChoose={(id) => open(asking, id)} />
        ) : (
          <>
            <Input autoFocus aria-label="Find a setting" placeholder="Blocked reply, cache size, retention…" value={typed} onChange={(e) => setTyped(e.target.value)} onKeyDown={(e) => e.key === "Enter" && found[0] && choose(found[0])} autoComplete="off" spellCheck={false} />
            <Rows label="Settings found">
              {found.slice(0, SHOWN).map((s) => (
                <Row key={`${s.holder?.many ?? ""}/${s.path}`} onClick={() => choose(s)}>
                  <span className="min-w-0 flex-1">
                    <span className="block text-body font-medium">{s.label}</span>
                    <span className="block text-small text-muted-foreground">{[s.holder?.many ?? "Settings", s.place].filter(Boolean).join(" › ")}</span>
                  </span>
                  {s.holder && s.holder !== here?.holder && <ChevronRightIcon className="size-4 text-muted-foreground" aria-hidden />}
                </Row>
              ))}
            </Rows>
            <More n={typed.trim() === "" ? -1 : found.length} none="No setting matches." />
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}
