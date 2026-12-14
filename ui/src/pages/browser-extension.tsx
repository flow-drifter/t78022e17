import { useIdentity } from "@/api/queries";
import { DownloadIcon } from "lucide-react";
import { PageHeader, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/common/states";
import { CopyField } from "@/components/common/copy-button";
import { Mono, SafeText } from "@/components/common/text";
import { Button } from "@/components/ui/button";
import { useQuery } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import { formatBytes } from "@/lib/format";

/**
 * Only core's own extension downloads are linked: `/browser-extension/<file>` for the build's own file
 * (web/browser_extension.rs serves only listed builds there, open without a session).
 */
export function safePath(p: string, file: string): string | null {
  return p === `/browser-extension/${file}` && /^[A-Za-z0-9._+-]+$/.test(file) && !file.includes("..") ? p : null;
}

const STEPS: Record<string, string[]> = {
  brave: [
    "Download the Brave build and unpack it into a folder that stays put.",
    "Open brave://extensions and turn on Developer mode.",
    "Choose Load unpacked and pick the folder.",
    "Open the extension's options and enter the address of a DoH listener with the temporary-allows API on.",
  ],
  // docs/decisions/0012-unsigned-firefox-extension.md: the build is unsigned (no builds go to
  // Mozilla), so it installs only where signature checks can be turned off, in a profile that holds
  // it and the content blocker reading Picket's browser lists, nothing else.
  firefox: [
    "Use Firefox ESR 128 or later, Developer Edition or Nightly: release Firefox only installs signed add-ons, and this build is unsigned.",
    "Create a Firefox profile just for browsing with Picket (about:profiles, Create a New Profile). Install only two add-ons in it: this extension and the content blocker that reads Picket's browser lists.",
    "In that profile only, open about:config and set xpinstall.signatures.required to false.",
    "Download the Firefox build (an unsigned .xpi) and check its SHA-256.",
    "Open about:addons, choose the gear menu, then Install Add-on From File…, and pick the file. To update, install the newer file the same way.",
    "Open the extension's options and enter the address of a DoH listener with the temporary-allows API on.",
  ],
};

/** The accepted risk of the Firefox steps (security.md §5, decision 0012). */
const FIREFOX_RISK =
  "Turning xpinstall.signatures.required off disables signature checks for every add-on in that Firefox profile, which is why the profile should hold this extension and the content blocker for Picket's browser lists, nothing else. The SHA-256 shown here comes from core, so it doesn't protect against a compromised core. The extension is optional.";

/** Browser extension: the Brave and Firefox builds, with SHA-256 sums and install steps. */
export function BrowserExtensionPage() {
  const downloads = useIdentity().data?.services.downloads;
  const builds = useQuery({ queryKey: ["browser-extension"], queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/browser-extension", { signal })), staleTime: Infinity });
  return (
    <div className="space-y-4">
      <PageHeader
        title="Browser extension"
        description="A block page and temporary allows in Brave and Firefox, served by the edge's bypass API. Check a download's SHA-256 before installing it."
      />
      <QueryView query={builds} what="Browser extension builds" rows={3} empty={<p className="text-body text-muted-foreground">No builds in this core package.</p>} isEmpty={(d) => d.items.length === 0}>
        {(d) => (
          <div className="grid gap-4 lg:grid-cols-2">
            {d.items.map((b) => {
              const path = safePath(b.path, b.file);
              const href = downloads && path ? downloads + path : null;
              return (
                <Panel key={b.path} title={<span className="capitalize">{b.browser}</span>} description={`Version ${b.version}, ${formatBytes(b.size)}`}>
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center gap-2 text-body">
                      <SafeText mono>{b.file}</SafeText>
                      {href && (
                        <Button asChild size="sm" variant="outline">
                          <a href={href} download>
                            <DownloadIcon /> Download
                          </a>
                        </Button>
                      )}
                    </div>
                    <div className="text-body">
                      SHA-256 <CopyField value={b.sha256} label="Copy the SHA-256" />
                    </div>
                  </div>
                </Panel>
              );
            })}
          </div>
        )}
      </QueryView>
      <div className="grid gap-4 lg:grid-cols-2">
        {Object.entries(STEPS).map(([browser, steps]) => (
          <Panel key={browser} title={<span>Install in <span className="capitalize">{browser}</span></span>}>
            <ol className="list-decimal space-y-1 pl-5 text-body">
              {steps.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ol>
            {browser === "firefox" && <p className="mt-2 text-caption text-muted-foreground">Accepted risk: {FIREFOX_RISK}</p>}
          </Panel>
        ))}
      </div>
      <p className="text-caption text-muted-foreground">
        Verify a download with <Mono>sha256sum</Mono> (Linux) or <Mono>shasum -a 256</Mono> (macOS) and compare it with the sum shown here.
      </p>
    </div>
  );
}
