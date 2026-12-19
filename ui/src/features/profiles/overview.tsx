// A profile at a glance (DESIGN §3 object page): what needs attention, who gets it and how, what
// it does, and the addresses it is reached and subscribed at. It shows the profile as saved.
import { Link } from "@tanstack/react-router";
import { AttentionCallout } from "@/components/patterns/attention";
import { Explain, Facts, Panel } from "@/components/patterns/page";
import { TimeAgo } from "@/components/patterns/time";
import { useIdentity, useBrowserLists, useConfigIssues, useSettings } from "@/api/queries";
import type { BrowserListView, ProfileDef } from "@/api/types";
import { formatCompact } from "@/lib/format";
import { BROWSER_LIST_NOTE, BROWSER_LIST_VARIANTS } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { ProfileSummary } from "./summary";
import { CopyValue } from "./copy";
import { isUsed, useProfileUsage } from "@/features/unifi/usage";
import { useReach } from "./data";
import { reachLine } from "./impact";
import { dohUrl, dotName, encryptedDns } from "@/features/network/edge-dns";
import { FIELDS, fieldOf, valuesOf } from "./model";

const settingsLink = (profileId: string, step: string) => (children: React.ReactNode, className: string) => (
  <Link to="/profiles/$profileId" params={{ profileId }} search={{ tab: "settings", step }} className={className}>
    {children}
  </Link>
);

/** What needs a person on this profile: core's findings about it, and what follows from its own lists. */
function Attention({ profile }: { profile: ProfileDef }) {
  const id = profile.id ?? "";
  const issues = useConfigIssues();
  const v = valuesOf(profile);
  const mine = (issues.data ?? []).filter((i) => i.entity === "profile" && i.id === id);
  const blocksNothing = v.block.length === 0 && v.lookup_providers.every((a) => a.timing !== "before_answer");
  const usage = useProfileUsage();
  const unused = usage.isSuccess && !isUsed(usage.data.find((row) => row.profile === id));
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
              action: field ? { label: "Open its settings", link: settingsLink(id, FIELDS[field].section) } : undefined,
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
            action: { label: "Choose its block bundles", link: settingsLink(id, "block") },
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

/** Who got the profile lately, and the addresses that name it. Its assignments are above (`ProfileUse`). */
function WhoGetsIt({ profile }: { profile: ProfileDef }) {
  const id = profile.id ?? "";
  const dnsName = profile.dns_name || id;
  const settings = useSettings();
  const reach = useReach(id);
  const dns = encryptedDns(settings.data?.settings);
  return (
    <Panel
      title="Who gets this profile"
      description="UniFi assignments decide who may use it: a network's, a client group's or a device tag's."
    >
      <Facts
        items={[
          [
            "Devices that got it",
            <>
              {reachLine(reach)}{" "}
              <Link to="/queries" search={{ profile: id }} className="underline underline-offset-2">
                See their queries
              </Link>
              .
            </>,
          ],
          [
            "Addresses that name it",
            settings.data === undefined ? (
              <span className="text-muted-foreground">{settings.error ? "The settings could not be read." : "Reading…"}</span>
            ) : dns === null ? (
              <>
                Encrypted DNS is off, so no address selects this profile.{" "}
                <Link to="/settings" search={{ tab: "web" }} className="underline underline-offset-2">
                  Set a name for the edges
                </Link>
                .
              </>
            ) : (
              <div className="space-y-1.5">
                <ul className="space-y-1" aria-label="Addresses that select this profile">
                  <li className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                    <span className="w-9 shrink-0 text-small text-muted-foreground">DoH</span>
                    <CopyValue value={dohUrl(dns, dnsName)} label="Copy the DoH URL" />
                  </li>
                  <li className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                    <span className="w-9 shrink-0 text-small text-muted-foreground">DoT</span>
                    <CopyValue value={dotName(dns, dnsName)} label="Copy the DoT name" />
                  </li>
                </ul>
                <p className="text-small text-muted-foreground">The edge checks whether the device may use this named profile.</p>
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
      {dirty && <Explain>This tab shows the profile as it is saved. Your unsaved changes are under Settings, with what they do above the Save button.</Explain>}
      <Attention profile={profile} />
      <WhoGetsIt profile={profile} />
      <Panel title="What it does">
        <ProfileSummary profile={profile} />
      </Panel>
      <BrowserLists profile={profile} />
    </div>
  );
}
