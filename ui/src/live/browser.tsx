import { useMemo, useState, type ReactNode } from "react";
import { ChevronDown, Download, ListFilter, Puzzle } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { useSettings } from "@/api/queries/core";
import { useEntities } from "@/api/queries/entities";
import { useBrowserExtensionBuilds, useBrowserLists } from "@/api/queries/lists";
import type { BrowserExtensionBuild, BrowserListView, IdentityInfo, ProfileDef } from "@/api/types";
import { dohUrl, encryptedDns } from "@/features/network/edge-dns";
import { BROWSER_LIST_NOTE, BROWSER_LIST_VARIANTS } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { EdgeAddresses } from "../../console/edge-addresses";
import { CopyValue } from "../../console/copy";
import { Choice, Note } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { resolveExtensionDownloadUrl, resolveListDownloadUrl, shouldWarnHttpDownloads } from "./download-url";
import { useLiveSession } from "./provider";

type BrowserKind = "brave" | "firefox";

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
  return (
    <div className="extension-build">
      <div>
        <strong>{name}</strong>
        {build && href ? (
          <>
            <small>
              v{escapeControl(build.version)} · {packageType}
            </small>
            <a className="text-link" download={build.file} href={href} aria-label={"Download for " + name}>
              <Download /> Download
            </a>
          </>
        ) : (
          <small>Build unavailable</small>
        )}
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
  const hasAnyDownload = rows.some((r) => r.href !== null);
  const warnHttp = hasAnyDownload && shouldWarnHttpDownloads(identity);

  return (
    <section>
      <h2>
        <Puzzle /> Picket extension
      </h2>
      <p>Shows why a page was blocked and lets you request temporary access. Browser lists work without it.</p>
      {buildsQuery.error && (
        <Note severity="warning" title="Could not load extension builds">
          <p>{errorMessage(buildsQuery.error)}</p>
        </Note>
      )}
      {warnHttp && (
        <Note severity="warning" title="Use HTTPS for downloads">
          Someone could change both the extension and its checksum over HTTP. Reopen Picket over HTTPS before downloading.
        </Note>
      )}
      {rows.map((row) => (
        <ExtensionBuildRow
          key={row.browser}
          browser={row.browser}
          name={row.name}
          packageType={row.packageType}
          build={row.build}
          href={row.href}
        />
      ))}
      {!hasAnyDownload && !buildsQuery.isPending && !buildsQuery.error && (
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

function ProfileSubscriptions({
  profiles,
  lists,
  identity,
  dns,
}: Readonly<{
  profiles: readonly ProfileDef[];
  lists: readonly BrowserListView[];
  identity: IdentityInfo | undefined;
  dns: ReturnType<typeof encryptedDns>;
}>) {
  const byProfile = useMemo(() => profileListMap(lists), [lists]);
  const [selectedId, setSelectedId] = useState<string>("");
  const [variant, setVariant] = useState<(typeof BROWSER_LIST_VARIANTS)[number]>(BROWSER_LIST_VARIANTS[0]);

  const effectiveId =
    selectedId && profiles.some((p) => p.id === selectedId)
      ? selectedId
      : (profiles.find((p) => p.id && byProfile.has(p.id))?.id ?? profiles[0]?.id ?? "");
  const profile = profiles.find((p) => p.id === effectiveId);

  if (!profile?.id) {
    return <p>Create a profile to get a browser list.</p>;
  }

  const profileLists = byProfile.get(profile.id);
  const chosen = profileLists?.[variant.kind];
  const url = resolveListDownloadUrl(identity, chosen?.url);
  const count = browserListRuleCount(chosen);
  const profileDnsName = profile.dns_name || profile.id;
  let unavailableMessage = "This profile’s allow and block bundles contain no browser rules.";
  if (chosen) {
    unavailableMessage =
      "Core’s downloads URL is not configured yet. Configure downloads in Administration to copy subscription links.";
  } else if (profileLists) {
    unavailableMessage = "This list variant is not currently published for this profile.";
  }

  return (
    <>
      <div className="browser-controls">
        <Choice
          label="Profile"
          value={profile.id}
          options={profiles.map((p) => ({ value: p.id ?? "", label: escapeControl(p.name || p.id || "") }))}
          onChange={setSelectedId}
        />
        {profileLists && (
          <fieldset className="segments" aria-label="Browser list">
            {BROWSER_LIST_VARIANTS.map((v) => (
              <button
                type="button"
                key={v.kind}
                aria-pressed={variant.kind === v.kind}
                onClick={() => setVariant(v)}
                title={v.name}
              >
                {v.kind === "all" ? "Full" : "DNS-pruned"}
              </button>
            ))}
          </fieldset>
        )}
      </div>
      {url ? (
        <div className="subscription">
          <p>
            {variant.who} {BROWSER_LIST_NOTE}
            {count !== null && ` (${fmt(count)} ${count === 1 ? "rule" : "rules"})`}
          </p>
          <CopyValue key={url} value={url} label="Copy subscription URL" />
        </div>
      ) : (
        <p>{unavailableMessage}</p>
      )}
      {dns && (
        <div className="subscription extension-address">
          <strong>Profile DoH URL</strong>
          <p>Use this DoH URL in a browser to pin DNS queries to {escapeControl(profile.name || profile.id)}.</p>
          <CopyValue
            key={dohUrl(dns, profileDnsName)}
            label="Copy profile DoH URL"
            value={dohUrl(dns, profileDnsName)}
          />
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
  const settings = settingsQuery.isError ? undefined : settingsQuery.data?.settings;
  const dns = encryptedDns(settings);

  let listsContent: ReactNode = null;
  if (profilesQuery.isPending || listsQuery.isPending) {
    listsContent = <p>Loading browser lists…</p>;
  } else if (!profilesQuery.error || profilesQuery.data) {
    listsContent = (
      <ProfileSubscriptions
        profiles={profilesQuery.data}
        lists={listsQuery.data ?? []}
        identity={identity}
        dns={dns}
      />
    );
  }

  return (
    <div className="live-scroll">
      <div className="browser-integration">
        <ExtensionDownloadsSection identity={identity}>
          {settingsQuery.isPending && <p>Loading Edge address…</p>}
          {!settingsQuery.isPending && settings?.edge_dns?.name == null && (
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
            <ListFilter /> Browser lists
          </h2>
          {profilesQuery.error && (
            <Note severity="warning" title="Could not load profiles">
              <p>{errorMessage(profilesQuery.error)}</p>
              <div className="live-banner-actions">
                <button type="button" className="action secondary" onClick={() => void profilesQuery.refetch()}>
                  Retry
                </button>
              </div>
            </Note>
          )}
          {listsQuery.error && (
            <Note severity="warning" title="Could not load browser lists">
              <p>{errorMessage(listsQuery.error)}</p>
              <div className="live-banner-actions">
                <button type="button" className="action secondary" onClick={() => void listsQuery.refetch()}>
                  Retry
                </button>
              </div>
            </Note>
          )}
          {listsContent}
        </section>
      </div>
    </div>
  );
}
