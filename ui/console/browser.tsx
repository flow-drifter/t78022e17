import { useView } from "./view-state";
import { encryptedDns } from "../src/features/network/edge-dns";
import { ChevronDown, Download, ListFilter, Puzzle } from "lucide-react";
import { extensions } from "virtual:review-data";
import { EdgeAddresses } from "./edge-addresses";
import { CopyValue } from "./copy";
import { BROWSER_LIST_VARIANTS } from "../src/lib/terms";
import { Choice, Note, profileOptions } from "./shared";
import type { Data } from "./model";

function BrowserLists({ data }: Readonly<{ data: Data }>) {
  const [selected, setSelected] = useView("profile");
  const [list, setList] = useView("list");
  const variant = BROWSER_LIST_VARIANTS.find((v) => v.kind === list) ?? BROWSER_LIST_VARIANTS[0];
  const profile = data.profiles.find((p) => p.id === selected) ?? data.profiles.find((p) => data.browserLists(p)) ?? data.profiles[0];
  if (!profile) return <p>Create a profile to get a browser list.</p>;
  const lists = data.browserLists(profile);
  return (
    <>
      <div className="browser-controls">
        <Choice label="Profile" value={profile.id} options={profileOptions(data)} onChange={setSelected} />
        {lists && (
          <fieldset className="segments" aria-label="Browser list">
            {BROWSER_LIST_VARIANTS.map((v) => (
              <button key={v.kind} aria-pressed={variant.kind === v.kind} onClick={() => setList(v === BROWSER_LIST_VARIANTS[0] ? "" : v.kind)} title={v.name}>
                {v.kind === "all" ? "Full" : "DNS-pruned"}
              </button>
            ))}
          </fieldset>
        )}
      </div>
      {lists ? (
        <div className="subscription">
          <p>{variant.who} Example URL for a content blocker.</p>
          <CopyValue key={lists[variant.kind]} value={lists[variant.kind]} label="Copy subscription URL" />
        </div>
      ) : (
        <p>This profile’s allow and block bundles contain no browser rules.</p>
      )}
    </>
  );
}

export function BrowserIntegration({ data }: Readonly<{ data: Data }>) {
  const dns = encryptedDns(data.settings.settings);
  return (
    <div className="browser-integration">
      <section>
        <h2>
          <Puzzle size={16} /> Picket extension
        </h2>
        <p>Shows why a page was blocked and lets you request temporary access. Browser lists work without it.</p>
        {location.protocol === "http:" && extensions.some((build) => build.href) && (
          <Note severity="warning" title="Use HTTPS for downloads">
            Someone could change both the extension and its checksum over HTTP. Reopen Picket over HTTPS before downloading.
          </Note>
        )}
        {extensions.map(({ browser, file, version, sha256, href }) => {
          const brave = browser === "brave";
          const name = brave ? "Brave" : "Firefox";
          const packageType = brave ? "ZIP" : "Unsigned XPI";
          return (
            <div className="extension-build" key={file}>
              <div>
                <strong>{name}</strong>
                {href ? (
                  <>
                    <small>
                      v{version} · {packageType}
                    </small>
                    <a className="text-link" download={file} href={href} aria-label={"Download for " + name}>
                      <Download /> Download
                    </a>
                  </>
                ) : (
                  <small>Build unavailable</small>
                )}
              </div>
              {href && (
                <details name="install">
                  <summary>
                    Installation and checksum <ChevronDown size={14} />
                  </summary>
                  <p>Verify the SHA-256 before installing.</p>
                  <code>{sha256}</code>
                  {brave ? (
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
              )}
            </div>
          );
        })}
        {dns ? <EdgeAddresses dns={dns} example /> : <p>Encrypted DNS is off in this demo.</p>}
      </section>
      <section>
        <h2>
          <ListFilter size={16} /> Browser lists
        </h2>
        <BrowserLists data={data} />
      </section>
    </div>
  );
}
