import { useMemo, type ReactNode } from "react";
import { ChevronDown, Download, ListFilter, Puzzle } from "lucide-react";
import { useSettings } from "@/api/queries/core";
import { useEntities } from "@/api/queries/entities";
import { useBrowserExtensionBuilds, useBrowserLists } from "@/api/queries/lists";
import type { BrowserExtensionBuild, BrowserListView, IdentityInfo, ProfileDef } from "@/api/types";
import { dohUrl, encryptedDns } from "@/features/network/edge-dns";
import { formatBytes } from "@/lib/format";
import { BROWSER_LIST_NOTE, BROWSER_LIST_VARIANTS } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { EdgeAddresses } from "../../console/edge-addresses";
import { CopyValue } from "../../console/copy";
import { Choice, Note } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { useView } from "../../console/view-state";
import {
  resolveExtensionDownloadUrl,
  resolveListDownloadUrl,
  shouldWarnHttpDownloads,
  unavailableDownloadsMessage,
} from "./download-url";
import { Loading, LoadingCopy } from "./loading";
import { profileChoice } from "./profile-label";
import { useLiveSession } from "./provider";
import { ReadErrorNote } from "./read-note";

type BrowserKind = "brave" | "firefox";
type BrowserListVariant = (typeof BROWSER_LIST_VARIANTS)[number];

const BROWSER_META: readonly { browser: BrowserKind; name: string; packageType: string }[] = [
  { browser: "brave", name: "Brave", packageType: "ZIP" },
  { browser: "firefox", name: "Firefox", packageType: "Unsigned XPI" },
];

function ExtensionInstallInstructions({ browser, sha256 }: Readonly<{ browser: BrowserKind; sha256: string }>) {
  return (
    <details name="install">
      <summary>
        Installation and checksum <ChevronDown size={14} />
      </summary>
      <p>Verify the SHA-256 before installing.</p>
      <code>{escapeControl(sha256)}</code>
      {browser === "brave" ? (
        <p>
          Unzip the download into a permanent folder. Open brave://extensions, enable Developer mode, choose Load
          unpacked and select the folder.
        </p>
      ) : (
        <p>
          Use Firefox ESR 128+, Developer Edition or Nightly. Standard Firefox requires a signed extension. Create a
          dedicated profile in about:profiles. In that profile only, set xpinstall.signatures.required to false in
          about:config. This disables signature checks for every add-on in the profile. Keep only Picket and your
          content blocker there. In about:addons, use the gear menu to install the XPI from file.
        </p>
      )}
    </details>
  );
}

function ExtensionBuildRow({
  browser,
  name,
  packageType,
  build,
  href,
}: Readonly<{
  browser: BrowserKind;
  name: string;
  packageType: string;
  build: BrowserExtensionBuild | undefined;
  href: string | null;
}>) {
  const metaText = build
    ? `v${escapeControl(build.version)} · ${packageType} · ${formatBytes(build.size)}`
    : null;
  return (
    <div className="extension-build">
      <div>
        <strong>{name}</strong>
        {build && href && (
          <>
            <small>{metaText}</small>
            <a className="text-link" download={build.file} href={href} aria-label={"Download for " + name}>
              <Download /> Download
            </a>
          </>
        )}
        {build && !href && (
          <>
            <small>{metaText}</small>
            <small>Downloads address unavailable</small>
          </>
        )}
        {!build && <small>Build unavailable</small>}
      </div>
      {build && href && <ExtensionInstallInstructions browser={browser} sha256={build.sha256} />}
    </div>
  );
}

function ExtensionDownloadsSection({ identity, children }: Readonly<{ identity: IdentityInfo | undefined; children: ReactNode }>) {
  const buildsQuery = useBrowserExtensionBuilds();

  const byBrowser = useMemo(() => {
    const map = new Map<string, BrowserExtensionBuild>();
    for (const item of buildsQuery.data?.items ?? []) {
      if (!map.has(item.browser)) map.set(item.browser, item);
    }
    return map;
  }, [buildsQuery.data]);

  const rows = BROWSER_META.map((meta) => {
    const build = byBrowser.get(meta.browser);
    const href = build ? resolveExtensionDownloadUrl(identity, build.path) : null;
    return { ...meta, build, href };
  });
  const hasBuildsData = buildsQuery.data !== undefined;
  const hasAnyBuild = rows.some((r) => r.build !== undefined);
  const hasAnyDownload = rows.some((r) => r.href !== null);
  const missingDownloadsUrl = hasAnyBuild && !hasAnyDownload;
  // Core publishes builds, so the warning keeps its place while they are read.
  const loadingDownloads = buildsQuery.isPending && Boolean(identity?.services.downloads);
  const warnHttp = (hasAnyDownload || loadingDownloads) && shouldWarnHttpDownloads(identity);

  return (
    <section>
      <h2>
        <Puzzle size={16} /> Picket extension
      </h2>
      <p>Shows why a page was blocked and lets you request temporary access. Browser lists work without it.</p>
      {buildsQuery.error && (
        <ReadErrorNote
          title={hasBuildsData ? "Could not refresh extension builds" : "Could not load extension builds"}
          error={buildsQuery.error}
          inCard={!hasBuildsData}
          onRetry={() => void buildsQuery.refetch()}
        />
      )}
      {warnHttp && (
        <Note severity="warning" title="Use HTTPS for downloads">
          Someone could change both the extension and its checksum over HTTP. Reopen Picket over HTTPS before downloading.
        </Note>
      )}
      {buildsQuery.isPending &&
        !hasBuildsData &&
        BROWSER_META.map(({ browser, name }) => (
          <div className="extension-build" key={browser}>
            <div>
              <strong>{name}</strong>
              <Loading layout="text">Loading extension build…</Loading>
            </div>
            <div aria-hidden="true">
              <small className="placeholder">&nbsp;</small>
            </div>
          </div>
        ))}
      {hasBuildsData &&
        rows.map((row) => (
          <ExtensionBuildRow
            key={row.browser}
            browser={row.browser}
            name={row.name}
            packageType={row.packageType}
            build={row.build}
            href={row.href}
          />
        ))}
      {hasBuildsData && missingDownloadsUrl && (
        <p>{unavailableDownloadsMessage("download packaged extension builds")}</p>
      )}
      {hasBuildsData && !hasAnyBuild && (
        <p>No packaged browser extension downloads are currently published by this Core instance.</p>
      )}
      {children}
    </section>
  );
}

function profileListMap(lists: readonly BrowserListView[] | undefined) {
  const byProfile = new Map<string, Partial<Record<"not_covered_by_dns" | "all", BrowserListView>>>();
  for (const item of lists ?? []) {
    if (item.kind !== "not_covered_by_dns" && item.kind !== "all") continue;
    const entry = byProfile.get(item.target) ?? {};
    entry[item.kind] = item;
    byProfile.set(item.target, entry);
  }
  return byProfile;
}

function browserListRuleCount(list: BrowserListView | undefined): number | null {
  const stats = list?.stats;
  if (!stats || typeof stats !== "object" || Array.isArray(stats)) return null;
  const s = stats as Record<string, unknown>;
  const count = s.rules ?? s.kept ?? s.total;
  return typeof count === "number" ? count : null;
}

function ProfileSubscriptionOutput({
  lists,
  listsPending,
  listsError,
  profileLists,
  chosen,
  url,
  variant,
}: Readonly<{
  lists: readonly BrowserListView[] | undefined;
  listsPending: boolean;
  listsError: unknown;
  profileLists: Partial<Record<"not_covered_by_dns" | "all", BrowserListView>> | undefined;
  chosen: BrowserListView | undefined;
  url: string | null;
  variant: BrowserListVariant;
}>) {
  if (listsPending && lists === undefined) {
    return (
      <div className="subscription">
        <p>
          {variant.who} {BROWSER_LIST_NOTE}
        </p>
        <output className="sr">Loading browser lists…</output>
        <LoadingCopy />
      </div>
    );
  }
  if (lists === undefined) {
    return listsError ? (
      <p>Browser list availability could not be verified while the list read failed.</p>
    ) : null;
  }
  if (url) {
    const count = browserListRuleCount(chosen);
    return (
      <div className="subscription">
        <p>
          {variant.who} {BROWSER_LIST_NOTE}
          {count !== null && ` (${fmt(count)} ${count === 1 ? "rule" : "rules"})`}
        </p>
        <CopyValue key={url} value={url} label="Copy subscription URL" />
      </div>
    );
  }
  if (chosen) {
    return <p>{unavailableDownloadsMessage("copy subscription links")}</p>;
  }
  if (profileLists) {
    return <p>This list variant is not currently published for this profile.</p>;
  }
  return <p>This profile’s allow and block bundles contain no browser rules.</p>;
}

function ProfileSubscriptions({
  profiles,
  lists,
  listsPending,
  listsError,
  selectedId,
  onSelectProfile,
  variant,
  onSelectVariant,
  identity,
  dns,
  dnsPending,
}: Readonly<{
  profiles: readonly ProfileDef[];
  lists: readonly BrowserListView[] | undefined;
  listsPending: boolean;
  listsError: unknown;
  selectedId: string;
  onSelectProfile: (id: string) => void;
  variant: BrowserListVariant;
  onSelectVariant: (variant: BrowserListVariant) => void;
  identity: IdentityInfo | undefined;
  dns: ReturnType<typeof encryptedDns>;
  dnsPending: boolean;
}>) {
  const byProfile = useMemo(() => profileListMap(lists), [lists]);

  const effectiveId =
    selectedId && profiles.some((p) => p.id === selectedId)
      ? selectedId
      : (profiles.find((p) => p.id && byProfile.has(p.id))?.id ?? profiles[0]?.id ?? "");
  const profile = profiles.find((p) => p.id === effectiveId);

  if (!profile?.id) {
    return <p>Create a profile to get a browser list.</p>;
  }

  const profileLists = lists !== undefined ? byProfile.get(profile.id) : undefined;
  const chosen = profileLists?.[variant.kind];
  const url = resolveListDownloadUrl(identity, chosen?.url);
  const profileDnsName = profile.dns_name || profile.id;

  return (
    <>
      <div className="browser-controls">
        <Choice
          label="Profile"
          value={profile.id}
          options={profiles.map(profileChoice)}
          onChange={onSelectProfile}
        />
        {(profileLists || (listsPending && lists === undefined)) && (
          <fieldset className="segments" aria-label="Browser list" disabled={!profileLists}>
            {BROWSER_LIST_VARIANTS.map((v) => (
              <button
                type="button"
                key={v.kind}
                aria-pressed={variant.kind === v.kind}
                onClick={() => onSelectVariant(v)}
                title={v.name}
              >
                {v.kind === "all" ? "Full" : "DNS-pruned"}
              </button>
            ))}
          </fieldset>
        )}
      </div>
      <ProfileSubscriptionOutput
        lists={lists}
        listsPending={listsPending}
        listsError={listsError}
        profileLists={profileLists}
        chosen={chosen}
        url={url}
        variant={variant}
      />
      {(dns || dnsPending) && (
        <div className="subscription extension-address">
          <strong>Profile DoH URL</strong>
          <p>Use this DoH URL in a browser to pin DNS queries to {escapeControl(profile.name || profile.id)}.</p>
          {dns ? (
            <CopyValue
              key={dohUrl(dns, profileDnsName)}
              label="Copy profile DoH URL"
              value={dohUrl(dns, profileDnsName)}
            />
          ) : (
            <LoadingCopy />
          )}
        </div>
      )}
    </>
  );
}

export function LiveBrowserPage({ go }: Readonly<{ go: Go }>) {
  const { identity } = useLiveSession();
  const profilesQuery = useEntities("profiles");
  const listsQuery = useBrowserLists();
  const settingsQuery = useSettings();
  const [selectedProfileId, setSelectedProfileId] = useView("profile");
  const [list, setList] = useView("list");
  const variant = BROWSER_LIST_VARIANTS.find((v) => v.kind === list) ?? BROWSER_LIST_VARIANTS[0];

  const settings = settingsQuery.data?.settings;
  const dns = encryptedDns(settings);
  const hasSettings = settings !== undefined;

  return (
    <div className="live-scroll">
      <div className="browser-integration">
        <ExtensionDownloadsSection identity={identity}>
          {settingsQuery.isPending && !hasSettings && (
            <>
              <output className="sr">Loading Edge address…</output>
              <EdgeAddresses loading={<LoadingCopy />} />
            </>
          )}
          {settingsQuery.error && (
            <ReadErrorNote
              title={hasSettings ? "Could not refresh encrypted DNS settings" : "Edge address unavailable"}
              prefix={
                hasSettings
                  ? "Showing last loaded DNS addresses. "
                  : "Could not read encrypted DNS settings from Core. "
              }
              error={settingsQuery.error}
              onRetry={() => void settingsQuery.refetch()}
            />
          )}
          {!settingsQuery.isPending && !settingsQuery.error && hasSettings && settings.edge_dns?.name == null && (
            <Note severity="warning" title="Edge address unavailable">
              <p>Could not read encrypted DNS settings from Core.</p>
            </Note>
          )}
          {dns && <EdgeAddresses dns={dns} />}
          {settings?.edge_dns?.name?.trim() === "" && (
            <p>
              Encrypted DNS is off. Set the encrypted DNS hostname in{" "}
              <a className="text-link" {...go.link("admin")}>Administration</a> to use the extension.
            </p>
          )}
        </ExtensionDownloadsSection>
        <section>
          <h2>
            <ListFilter size={16} /> Browser lists
          </h2>
          {profilesQuery.error && (
            <ReadErrorNote
              title={profilesQuery.data ? "Could not refresh profiles" : "Could not load profiles"}
              error={profilesQuery.error}
              inCard={!profilesQuery.data}
              onRetry={() => void profilesQuery.refetch()}
            />
          )}
          {listsQuery.error && (
            <ReadErrorNote
              title={listsQuery.data ? "Could not refresh browser lists" : "Could not load browser lists"}
              error={listsQuery.error}
              onRetry={() => void listsQuery.refetch()}
            />
          )}
          {profilesQuery.isPending && <Loading rows={6}>Loading profiles…</Loading>}
          {profilesQuery.data && (
            <ProfileSubscriptions
              profiles={profilesQuery.data}
              lists={listsQuery.data}
              listsPending={listsQuery.isPending}
              listsError={listsQuery.error}
              selectedId={selectedProfileId}
              onSelectProfile={setSelectedProfileId}
              variant={variant}
              onSelectVariant={(v) => setList(v === BROWSER_LIST_VARIANTS[0] ? "" : v.kind)}
              identity={identity}
              dns={dns}
              dnsPending={settingsQuery.isPending && !hasSettings}
            />
          )}
        </section>
      </div>
    </div>
  );
}
