// A profile at a glance (DESIGN §3 object page): what needs attention, who gets it and how, what
// it does, and the addresses it is reached and subscribed at. It shows the profile as saved.
import { Link } from "@tanstack/react-router";
import { UserPlusIcon } from "lucide-react";
import { AttentionCallout } from "@/components/patterns/attention";
import { Explain, Facts, Panel } from "@/components/patterns/page";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { useIdentity, useBrowserLists, useConfigIssues, useEntities } from "@/api/queries";
import type { BrowserListView, ProfileDef } from "@/api/types";
import { formatCompact, formatNumber } from "@/lib/format";
import { BROWSER_LIST_NOTE, BROWSER_LIST_VARIANTS, PROFILE_REASON } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { ProfileSummary } from "@/features/devices/device-page";
import { CopyValue } from "./copy";
import { useProfileUsage } from "@/features/unifi/usage";
import { useReach } from "./data";
import { useEndpointDevices } from "./data";
import { endpointLine } from "./impact";
import { FIELDS, fieldOf, profileEndpoints, valuesOf } from "./model";

const tabLink = (profileId: string, tab: "protection" | "settings") => (children: React.ReactNode, className: string) => (
  <Link to="/profiles/$profileId" params={{ profileId }} search={{ tab }} className={className}>
    {children}
  </Link>
);

/** What needs a person on this profile: core's findings about it, and what follows from its own lists. */
function Attention({ profile }: { profile: ProfileDef }) {
  const id = profile.id ?? "";
  const issues = useConfigIssues();
  const { reach } = useReach(id);
  const v = valuesOf(profile);
  const mine = (issues.data ?? []).filter((i) => i.entity === "profile" && i.id === id);
  const blocksNothing = v.block.length === 0 && v.lookup_providers.every((a) => a.timing !== "before_answer");
  const usage = useProfileUsage();
  const unused = usage.isSuccess && !usage.data.some((row) => row.profile === id && row.bindings.length) && reach !== null && !reach.isDefault && reach.entries.length === 0;
  return (
    <>
      {mine.map((i) => {
        const field = i.field ? fieldOf(i.field) : null;
        return (
          <AttentionCallout
            key={`${i.code}:${i.field ?? ""}`}
            item={{
              tone: i.severity === "error" ? "critical" : "attention",
              title: field ? `${FIELDS[field].label}: ${i.message}` : i.message,
              effect: i.severity === "error" ? "Core found this in the saved configuration. Until it is fixed, a change that leaves it in place can be refused." : "Core warns about this. The profile works, but may not do what is meant.",
              action: field ? { label: `Open ${FIELDS[field].tab === "protection" ? "Protection" : "Settings"}`, link: tabLink(id, FIELDS[field].tab) } : undefined,
            }}
          />
        );
      })}
      {issues.error && !issues.data && <Explain>Whether core has findings about this profile could not be read.</Explain>}
      {blocksNothing && (
        <AttentionCallout
          item={{
            tone: "attention",
            title: "This profile blocks nothing",
            effect: "It has no block bundle and no lookup asked before answering, so every name its devices ask for is answered.",
            action: { label: "Open Protection", link: tabLink(id, "protection") },
          }}
        />
      )}
      {unused && (
        <AttentionCallout
          item={{
            tone: "info",
            title: "No assignments use this profile",
            effect: "Assign the profile to a network, client group or device tag before clients can use it.",
            action: {
              label: "Assign it in Networks",
              link: (c, cls) => (
                <Link to="/networks" className={cls}>
                  {c}
                </Link>
              ),
            },
          }}
        />
      )}
    </>
  );
}

/** The three ways a device comes to a profile (terminology: endpoint, client entry, default), each with what is known about it. */
function WhoGetsIt({ profile }: { profile: ProfileDef }) {
  const id = profile.id ?? "";
  const endpoint = useEndpointDevices(id);
  const listeners = useEntities("listeners");
  const { reach, failed } = useReach(id);
  const endpoints = listeners.data ? profileEndpoints(id, listeners.data) : null;
  const unknown = failed ? "Could not be read." : "Reading…";
  return (
    <Panel
      title="Who gets this profile"
      description="UniFi assignments determine access on connected sites. The client list and default shown here apply only to standalone edges."
      actions={
        <Button asChild variant="outline" size="sm">
          <Link to="/new/client" search={{ profile: id }}>
            <UserPlusIcon /> New client with this profile
          </Link>
        </Button>
      }
    >
      <Facts
        items={[
          [
            PROFILE_REASON.client.label,
            reach === null ? (
              <span className="text-muted-foreground">{unknown}</span>
            ) : reach.entries.length === 0 ? (
              "No client entry assigns it."
            ) : (
              <ul className="flex flex-wrap gap-x-3 gap-y-0.5" aria-label="Client entries that assign this profile">
                {reach.entries.map((c) => (
                  <li key={c.name}>
                    <Link to="/clients/$clientName" params={{ clientName: c.name ?? "" }} className="underline underline-offset-2">
                      <SafeText>{c.name}</SafeText>
                    </Link>
                  </li>
                ))}
              </ul>
            ),
          ],
          [
            PROFILE_REASON.default.label,
            reach === null ? (
              <span className="text-muted-foreground">{unknown}</span>
            ) : (
              <>
                {reach.isDefault ? "Yes: every device no client entry gives another profile gets this one." : "No."}{" "}
                <Link to="/devices" search={{ tab: "clients" }} className="underline underline-offset-2">
                  The default is set with the client list
                </Link>
                .
              </>
            ),
          ],
          [
            "Seen devices that get it",
            reach === null ? (
              <span className="text-muted-foreground">{unknown}</span>
            ) : (
              <>
                {reach.devices.length === 0 ? "None, by the client list and the default." : `${formatNumber(reach.devices.length)}, by the client list and the default.`}{" "}
                <Link to="/profiles/$profileId/devices" params={{ profileId: id }} className="underline underline-offset-2">
                  See its devices and what they asked
                </Link>
                .
              </>
            ),
          ],
          [
            PROFILE_REASON.listener_endpoint.label,
            endpoints === null ? (
              <span className="text-muted-foreground">{listeners.error ? "The listeners could not be read." : "Reading…"}</span>
            ) : endpoints.length === 0 ? (
              <>
                No DoH or DoT listener is assigned to an edge, so no address selects this profile.{" "}
                <Link to="/listeners" className="underline underline-offset-2">
                  Listeners
                </Link>
              </>
            ) : (
              <div className="space-y-1.5">
                <ul className="space-y-1" aria-label="Addresses that select this profile">
                  {endpoints.map((e) => (
                    <li key={`${e.kind}:${e.value}`} className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                      <span className="w-9 shrink-0 text-small text-muted-foreground">{e.kind === "doh" ? "DoH" : "DoT"}</span>
                      <CopyValue value={e.value} label={`Copy the ${e.kind === "doh" ? "DoH URL" : "DoT name"} of ${escapeControl(e.listener)}`} />
                      <span className="text-small text-muted-foreground">
                        listener <SafeText>{e.listener}</SafeText>
                      </span>
                    </li>
                  ))}
                </ul>
                <p className="text-small text-muted-foreground">The edge checks whether the device may use this named profile. {endpointLine(endpoint)}</p>
              </div>
            ),
          ],
        ]}
      />
    </Panel>
  );
}

const VARIANTS = BROWSER_LIST_VARIANTS;

function listCounts(l: BrowserListView): string | null {
  if (!l.stats || typeof l.stats !== "object") return null;
  const entries = Object.entries(l.stats as Record<string, unknown>).filter(([, n]) => typeof n === "number");
  return entries.length ? entries.map(([k, n]) => `${escapeControl(k.replace(/_/g, " "))}: ${formatCompact(n as number)}`).join(" · ") : null;
}

function BrowserLists({ profile }: { profile: ProfileDef }) {
  const downloads = useIdentity().data?.services.downloads;
  const lists = useBrowserLists();
  if (!profile.browser_list?.enabled) return null;
  return (
    <Panel title="Browser lists" description={`Subscriptions for a browser's content blocker, made from this profile's bundles. ${BROWSER_LIST_NOTE} A subscription protects only for the rules it contains.`}>
      {lists.data === undefined ? (
        <Explain>{lists.error ? "The published lists could not be read." : "Reading the published lists…"}</Explain>
      ) : (
        <ul className="space-y-3">
          {VARIANTS.map((variant) => {
            const l = lists.data.find((x) => x.kind === variant.kind && x.target === profile.id);
            const counts = l ? listCounts(l) : null;
            return (
              <li key={variant.kind} className="space-y-0.5">
                <p className="text-body font-medium">{variant.name}</p>
                <p className="text-small text-muted-foreground">{variant.who}</p>
                {l ? (
                  <>
                    {downloads ? <CopyValue value={`${downloads}${l.url}`} label={`Copy the address of the list ${variant.name}`} /> : "Download address unavailable"}
                    <p className="text-small text-muted-foreground">
                      Written <TimeAgo value={l.written_at} />
                      {counts ? ` · ${counts}` : ""}
                    </p>
                  </>
                ) : (
                  <p className="text-small text-muted-foreground">Not written yet: it appears after the next build of the profile&apos;s bundles.</p>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </Panel>
  );
}

export function ProfileOverview({ profile, dirty }: { profile: ProfileDef; dirty: boolean }) {
  return (
    <div className="space-y-4">
      {dirty && <Explain>This tab shows the profile as it is saved. Your unsaved changes are on the other tabs, with what they do above the Save button.</Explain>}
      <Attention profile={profile} />
      <WhoGetsIt profile={profile} />
      <Panel title="What it does">
        <ProfileSummary profile={profile} />
      </Panel>
      <BrowserLists profile={profile} />
    </div>
  );
}
