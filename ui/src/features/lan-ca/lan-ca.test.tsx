// The LAN CA page: what a zones change does to this browser, said and prepared before it is made
// (core re-issues its own web certificate from the new root at once), the new root fetched and
// held when the change is made, and the names in use the new zones would leave out. The rotation
// itself is in rotation.test.tsx (what is sent, lost answers, roots replaced elsewhere),
// refusals.test.tsx (core's refusals and its clock) and events.test.tsx (the edges' progress).
import { createHash, webcrypto } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { captureDownloads } from "@/test/downloads";
import type { SettingsView } from "@/api/types";
import { browserEffect, coreRename, edgeRename, pemFingerprint, recoverySteps, rootCertificate, rotationSteps, uncoveredNames, wayBackText, webCertificate } from "./rotation";
import { bootstrap, FRESH, ROTATING, T, lancaEvent, socket, withWeb, type Rec } from "./testing";

/** A certificate as PEM (its bytes needn't parse: the page takes the fingerprint of what the PEM holds). */
const DER = Buffer.from("a root certificate, for the test's purposes");
const PEM = `-----BEGIN CERTIFICATE-----\n${DER.toString("base64")}\n-----END CERTIFICATE-----\n`;
const PEM_FINGERPRINT = `SHA256:${createHash("sha256").update(DER).digest("hex")}`;
/** Another certificate, as PEM. */
const OTHER_PEM = `-----BEGIN CERTIFICATE-----\n${Buffer.from("another root").toString("base64")}\n-----END CERTIFICATE-----\n`;

/** Core after the change: the captured rotating view, its root the one `PEM` is. */
const rotatedTo = (web: Rec = {}): SettingsView => withWeb({ ...ROTATING, lanca: { ...ROTATING.lanca, pem: PEM, fingerprint: PEM_FINGERPRINT } }, web);

/** A core that rotates on PUT and serves its root as PEM in the settings response. */
function rotatingCore({ web = {}, pem = PEM }: { web?: Rec; pem?: string | null } = {}) {
  let state: SettingsView = withWeb(FRESH, web);
  const served = { pem };
  const answer = () => ({ ...state, lanca: { ...state.lanca, pem: served.pem ?? "" } });
  const api = mockApi([
    bootstrap,
    { method: "GET", path: "/settings", pure: true, body: answer },
    {
      method: "PUT",
      path: "/settings",
      refuses: true,
      body: () => {
        state = rotatedTo(web);
        return answer();
      },
    },
  ]);
  return { ...api, served };
}

/** Adds `lan.example` and confirms the change. */
async function rotate(user: ReturnType<typeof userEvent.setup>) {
  await user.type(await screen.findByLabelText("Zones", undefined, T), "lan.example{Enter}");
  await user.click(screen.getByRole("button", { name: /Change zones/ }));
  await user.click(await screen.findByRole("button", { name: "Make a new root" }, T));
}

describe("what a zones change does to this browser, by core's web certificate", () => {
  it("only a web certificate from the LAN CA changes with the root (web.tls managed, core's default)", () => {
    expect(webCertificate(undefined)).toBe("managed");
    expect(webCertificate({ tls: null })).toBe("managed");
    expect(browserEffect(FRESH.settings.web).affected).toBe(true);
    expect(browserEffect(FRESH.settings.web).text).toMatch(/stops trusting core on its next connection/);
    expect(browserEffect({ tls: "file" })).toMatchObject({ affected: false });
    expect(browserEffect({ tls: "file" }).text).toMatch(/keeps working/);
    expect(browserEffect({ tls: "off" })).toMatchObject({ affected: false });
    const lost = browserEffect({ tls: "off" }, { from: "picket.home.arpa", to: "picket.lan.example" });
    expect(lost.affected).toBe(true);
    expect(lost.text).toMatch(/under picket\.home\.arpa, which core refuses .* by picket\.lan\.example/);
  });

  it("the new root can't be installed beforehand, and the steps say so instead of promising a download", () => {
    const steps = rotationSteps(FRESH.settings.web).join(" ");
    expect(steps).toMatch(/can't be installed beforehand, since core makes it with this change/);
    expect(steps).toMatch(/this page keeps the new root from the response for you to save and install/);
    expect(steps).not.toMatch(/download it on this page/);
  });

  it("the ways back in: the certificate warning, the plain-HTTP port when set, the file on core's host", () => {
    const none = recoverySteps(FRESH.settings.web, "/lanca/ca.crt").map(wayBackText);
    expect(none).toHaveLength(3);
    expect(none[0]).toMatch(/accept the browser's certificate warning once/);
    expect(none[0]).toMatch(/no HSTS header/);
    expect(none[1]).toMatch(/plain-HTTP port is not set \(downloads\.http_port\)/);
    expect(none[2]).toMatch(/lanca\/ca\.crt in core's data directory/);
    const set = recoverySteps({ tls: "managed", downloads_http: "http://downloads.example:8080" }, "/lanca/ca.crt");
    expect(set[1]!.link).toEqual({ href: `http://downloads.example:8080/lanca/ca.crt`, label: "plain-HTTP port 8080" });
    // Not affected: nothing to recover from.
    expect(recoverySteps({ tls: "file" }, "/lanca/ca.crt")).toEqual([]);
    expect(recoverySteps({ tls: "off", downloads_http: "http://downloads.example:8080" }, "/lanca/ca.crt")).toEqual([]);
  });

  it("the page states the effect and the ways back before anything is confirmed, and again in the confirmation", async () => {
    const user = userEvent.setup();
    const { calls } = rotatingCore();
    renderApp("/lan-ca");
    const note = await screen.findByTestId("lanca-browser", undefined, T);
    expect(note).toHaveTextContent("If this browser loses this page");
    expect(note).toHaveTextContent(/web\.tls is managed/);
    const ways = within(note).getByRole("list", { name: "Ways back in" });
    expect(within(ways).getAllByRole("listitem")).toHaveLength(3);
    expect(within(ways).getByRole("link", { name: "plain-HTTP port 8080" })).toHaveAttribute("href", `http://downloads.example:8080/lanca/ca.crt`);
    await user.type(screen.getByLabelText("Zones"), "lan.example{Enter}");
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    const dialog = await screen.findByRole("alertdialog", { name: "Make a new LAN CA root?" }, T);
    expect(dialog).toHaveTextContent(/can't be installed beforehand/);
    expect(within(within(dialog).getByRole("list", { name: "Ways back in after the change" })).getAllByRole("listitem")).toHaveLength(3);
    // The keyboard starts on Cancel, not on the button that makes the root.
    expect(within(dialog).getByRole("button", { name: "Cancel" })).toHaveFocus();
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(mutations(calls)).toHaveLength(0);
  });

  it("with certificate files or no TLS it says this browser is not affected, and lists no way back", async () => {
    mockApi([{ method: "GET", path: "/settings", body: withWeb(FRESH, { tls: "file", cert_file: "/etc/picket/web.crt", key_file: "/etc/picket/web.key" }) }]);
    const app = renderApp("/lan-ca");
    const note = await screen.findByTestId("lanca-browser", undefined, T);
    expect(note).toHaveTextContent("This browser is not affected");
    expect(note).toHaveTextContent(/web\.tls is file/);
    expect(within(note).queryByRole("list")).toBeNull();
    expect(within(screen.getByRole("region", { name: "Device trust" })).getByText(/browsers don't need the root to open Picket/)).toBeInTheDocument();
    app.unmount();
    mockApi([{ method: "GET", path: "/settings", body: withWeb(FRESH, { tls: "off" }) }]);
    renderApp("/lan-ca");
    expect(await screen.findByTestId("lanca-browser", undefined, T)).toHaveTextContent(/without TLS \(web\.tls is off\)/);
  });
});

describe("what a rotation does to this browser and the devices", () => {
  it("says this browser loses the page on its next connection, and that devices fail as soon as their edge re-issues", () => {
    const steps = rotationSteps(FRESH.settings.web).join(" ");
    expect(FRESH.settings.web?.tls).toBe("managed");
    expect(steps).toMatch(/this browser/);
    expect(steps).toMatch(/next connection/);
    expect(steps).toMatch(/as soon as/);
    expect(steps).not.toMatch(/until then/i);
    expect(rotationSteps(bootstrap.body.services).join(" ")).toMatch(/plain-HTTP port 8080/);
    expect(rotationSteps(FRESH.settings.web).join(" ")).not.toMatch(/plain-HTTP/);
    // Core's web certificate from a file, or plain HTTP: this page isn't affected.
    expect(rotationSteps(withWeb(FRESH, { tls: "file" }).settings.web).join(" ")).not.toMatch(/this browser loses/);
    expect(rotationSteps(withWeb(FRESH, { tls: "off" }).settings.web).join(" ")).not.toMatch(/this browser loses/);
    // Left out, web.tls is managed (core's default).
    expect(rotationSteps(undefined).join(" ")).toMatch(/this browser loses this page on its next connection/);
    expect(rotationSteps({ downloads_http: null }).join(" ")).toMatch(/this browser loses/);
  });

  it("the confirmation and the warning list the steps for core's own web settings", async () => {
    const user = userEvent.setup();
    const start = FRESH;
    mockApi([{ method: "GET", path: "/settings", body: start }]);
    renderApp("/lan-ca");
    const warning = await screen.findByRole("list", { name: "What a zones change does" }, T);
    for (const t of rotationSteps(start.settings.web)) expect(within(warning).getByText(t)).toBeInTheDocument();
    await user.type(screen.getByLabelText("Zones"), "lan.example{Enter}");
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    expect(dialog).toHaveTextContent(/this browser loses this page on its next connection/);
  });

  it("the done alert says to install the root on this browser now, with the plain-HTTP link when set", async () => {
    const user = userEvent.setup();
    let state: SettingsView = FRESH;
    mockApi([
      bootstrap,
      { method: "GET", path: "/settings", pure: true, body: () => state },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: () => {
          state = ROTATING;
          return state;
        },
      },
    ]);
    renderApp("/lan-ca");
    await rotate(user);
    const done = await screen.findByTestId("lanca-rotated", undefined, T);
    expect(done).toHaveTextContent(/trust it on every device/);
    expect(done).toHaveTextContent(/this browser now/);
    expect(done).toHaveTextContent(/as soon as its edge re-issues/);
    expect(within(done).getByRole("link", { name: /plain-HTTP port 8080/ })).toHaveAttribute("href", `http://downloads.example:8080${ROTATING.lanca.download}`);
  });
});

describe("the new root, fetched and held when the change is made", () => {
  it("computes a root's fingerprint as core writes it; none without a certificate", async () => {
    vi.stubGlobal("crypto", webcrypto);
    expect(await pemFingerprint(PEM)).toBe(PEM_FINGERPRINT);
    expect(await pemFingerprint("not a certificate")).toBeNull();
    vi.stubGlobal("crypto", {});
    expect(await pemFingerprint(PEM)).toBeNull();
  });

  it("takes exactly one certificate from core's answer, and gives a PEM of the very bytes it fingerprints", async () => {
    vi.stubGlobal("crypto", webcrypto);
    expect(rootCertificate("nothing here")).toEqual({ why: "the answer holds no certificate" });
    // Several: which would be the root isn't known, so none is taken (and none fingerprinted).
    expect(rootCertificate(PEM + OTHER_PEM)).toEqual({ why: "the answer holds 2 certificates, not the one root" });
    expect(await pemFingerprint(PEM + OTHER_PEM)).toBeNull();
    expect(rootCertificate("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n")).toEqual({ why: "the certificate in the answer can't be read" });
    expect(rootCertificate("-----BEGIN CERTIFICATE-----\nAAAA")).toEqual({ why: "the certificate in the answer can't be read" });
    // Text around the block, other line endings: the PEM given is the certificate alone, made again.
    const one = rootCertificate(`core's root\r\n${PEM.replace(/\n/g, "\r\n")}trailing text\r\n`);
    expect(one).toEqual({ der: new Uint8Array(DER), pem: PEM });
    // A long certificate: 64 characters a line, and the same bytes back.
    const long = Buffer.alloc(200, 7);
    const held = rootCertificate(`-----BEGIN CERTIFICATE-----\n${long.toString("base64")}\n-----END CERTIFICATE-----`);
    if ("why" in held) throw new Error(held.why);
    expect(held.pem.split("\n").slice(1, -2).map((l) => l.length)).toEqual([64, 64, 64, 64, 12]);
    expect(Buffer.from(held.der)).toEqual(long);
    expect(rootCertificate(held.pem)).toEqual(held);
    expect(await pemFingerprint(held.pem)).toBe(`SHA256:${createHash("sha256").update(long).digest("hex")}`);
    // Every byte value, high ones included: the same bytes, no character conversion in between.
    const all = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
    const every = rootCertificate(`-----BEGIN CERTIFICATE-----\n${all.toString("base64")}\n-----END CERTIFICATE-----`);
    if ("why" in every) throw new Error(every.why);
    expect(Buffer.from(every.der)).toEqual(all);
    expect(Buffer.from(every.pem.replace(/-----[A-Z ]+-----|\s+/g, ""), "base64")).toEqual(all);
    expect(await pemFingerprint(every.pem)).toBe(`SHA256:${createHash("sha256").update(all).digest("hex")}`);
  });

  it("fetches the root at once, checks it against the fingerprint core reported, and offers it to save or copy; the result takes the focus", async () => {
    vi.stubGlobal("crypto", webcrypto);
    const user = userEvent.setup();
    const saved = captureDownloads();
    const { calls } = rotatingCore();
    renderApp("/lan-ca");
    await rotate(user);
    const done = await screen.findByTestId("lanca-rotated", undefined, T);
    expect(done).toHaveTextContent(PEM_FINGERPRINT);
    expect(done).toHaveTextContent(`replacing root ${FRESH.lanca.fingerprint}`);
    await waitFor(() => expect(done).toHaveFocus(), T);
    const root = within(done).getByTestId("lanca-new-root");
    await waitFor(() => expect(root).toHaveTextContent("This page holds the new root's certificate. Its fingerprint is the one core reported."), T);
    expect(calls.filter((c) => c.path === "/lanca/ca.pem")).toHaveLength(0);
    // The ways back are with it, for when it is too late to read them elsewhere.
    expect(within(within(done).getByRole("list", { name: "Ways back in after the change" })).getAllByRole("listitem")).toHaveLength(3);
    await user.click(within(root).getByRole("button", { name: /Copy the new root/ }));
    expect(await within(root).findByText("Copied.", undefined, T)).toBeInTheDocument();
    expect(await navigator.clipboard.readText()).toBe(PEM);
    await user.click(within(root).getByRole("button", { name: /Save the new root/ }));
    expect(saved).toHaveLength(1);
    expect(saved[0]!.name).toBe("picket-lan-ca.pem");
    expect(await saved[0]!.blob.text()).toBe(PEM);
    // Still there afterwards: the outcome doesn't go away by itself.
    expect(screen.getByTestId("lanca-rotated")).toBeInTheDocument();
    expect(root).toHaveTextContent(/You have the root: install it/);
  });

  it("asks before leaving until the root is copied, or saved and the save confirmed: a save not confirmed (it may have been cancelled) still asks", async () => {
    // #132: a download can be cancelled, and the page can't see it, so a Save alone keeps nothing.
    vi.stubGlobal("crypto", webcrypto);
    const user = userEvent.setup();
    const saved = captureDownloads();
    rotatingCore();
    const { router } = renderApp("/lan-ca");
    await rotate(user);
    const root = within(await screen.findByTestId("lanca-rotated", undefined, T)).getByTestId("lanca-new-root");
    await within(root).findByRole("button", { name: /Save the new root/ }, T);
    expect(within(root).queryByRole("button", { name: "I saved the file" })).toBeNull();
    const leave = async () => {
      await user.click(screen.getByRole("link", { name: "UniFi Devices" }));
      const ask = await screen.findByRole("alertdialog", { name: "Leave without the new root?" }, T);
      expect(ask).toHaveTextContent(/may not open Picket again until it trusts that root/);
      expect(ask).toHaveTextContent("Copy it on this page, or save it and confirm the save there, first.");
      await user.click(within(ask).getByRole("button", { name: "Stay on this page" }));
      await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull(), T);
      expect(router.state.location.pathname).toBe("/lan-ca");
    };
    await leave();
    // Saved, not confirmed: the download may have been cancelled.
    await user.click(within(root).getByRole("button", { name: /Save the new root/ }));
    expect(saved).toHaveLength(1);
    expect(root).toHaveTextContent("Leaving this page asks first until the root is copied, or saved and the save confirmed.");
    expect(within(root).getByTestId("lanca-confirm-save")).toHaveTextContent(/the download can be cancelled/);
    await leave();
    // Confirmed: kept.
    await user.click(within(root).getByRole("button", { name: "I saved the file" }));
    expect(root).toHaveTextContent(/You have the root: install it/);
    expect(within(root).queryByRole("button", { name: "I saved the file" })).toBeNull();
    await user.click(screen.getByRole("link", { name: "UniFi Devices" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/unifi-devices"), T);
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("says when the root could not be fetched, fetches it again on request, and still asks before leaving", async () => {
    const user = userEvent.setup();
    const { calls, served } = rotatingCore({ pem: null });
    const { router } = renderApp("/lan-ca");
    await rotate(user);
    const root = within(await screen.findByTestId("lanca-rotated", undefined, T)).getByTestId("lanca-new-root");
    await waitFor(() => expect(root).toHaveTextContent(/The new root could not be fetched \(the answer holds no certificate\)/), T);
    await user.click(screen.getByRole("link", { name: "UniFi Devices" }));
    const ask = await screen.findByRole("alertdialog", { name: "Leave without the new root?" }, T);
    expect(ask).toHaveTextContent(/It isn't held on this page yet/);
    await user.click(within(ask).getByRole("button", { name: "Stay on this page" }));
    expect(router.state.location.pathname).toBe("/lan-ca");
    served.pem = PEM;
    await user.click(within(root).getByRole("button", { name: "Fetch it again" }));
    await within(root).findByRole("button", { name: /Save the new root/ }, T);
    expect(calls.filter((c) => c.path === "/lanca/ca.pem")).toHaveLength(0);
  });

  it("warns when the certificate fetched is not the root core reported", async () => {
    vi.stubGlobal("crypto", webcrypto);
    const user = userEvent.setup();
    const other = Buffer.from("another root");
    rotatingCore({ pem: `-----BEGIN CERTIFICATE-----\n${other.toString("base64")}\n-----END CERTIFICATE-----\n` });
    renderApp("/lan-ca");
    await rotate(user);
    const root = within(await screen.findByTestId("lanca-rotated", undefined, T)).getByTestId("lanca-new-root");
    const warning = await within(root).findByRole("alert", undefined, T);
    expect(warning).toHaveTextContent(`SHA256:${createHash("sha256").update(other).digest("hex")}`);
    expect(warning).toHaveTextContent(/not the one above: the root may have changed again/);
    expect(root).not.toHaveTextContent("Its fingerprint is the one core reported.");
  });

  it("a certificate that isn't the root core reported, saved or copied, still asks before leaving; it is fetched again on request", async () => {
    // #132: Save and Copy took a mismatched certificate for the root, and only a failed fetch
    // could be retried.
    vi.stubGlobal("crypto", webcrypto);
    const user = userEvent.setup();
    const saved = captureDownloads();
    const other = Buffer.from("another root");
    const { calls, served } = rotatingCore({ pem: `-----BEGIN CERTIFICATE-----\n${other.toString("base64")}\n-----END CERTIFICATE-----\n` });
    const { router } = renderApp("/lan-ca");
    await rotate(user);
    const root = within(await screen.findByTestId("lanca-rotated", undefined, T)).getByTestId("lanca-new-root");
    await within(root).findByRole("alert", undefined, T);
    await user.click(within(root).getByRole("button", { name: /Save the new root/ }));
    await user.click(within(root).getByRole("button", { name: /Copy the new root/ }));
    expect(await within(root).findByText("Copied.", undefined, T)).toBeInTheDocument();
    expect(saved).toHaveLength(1);
    expect(root).toHaveTextContent("Leaving this page keeps asking: the certificate held isn't known to be the root core reported.");
    expect(root).not.toHaveTextContent(/You have the root/);
    // Its save can't be confirmed: it isn't the root.
    expect(within(root).queryByRole("button", { name: "I saved the file" })).toBeNull();
    await user.click(screen.getByRole("link", { name: "UniFi Devices" }));
    const ask = await screen.findByRole("alertdialog", { name: "Leave without the new root?" }, T);
    expect(ask).toHaveTextContent("The certificate this page fetched isn't that root: stay, and fetch it again on this page.");
    await user.click(within(ask).getByRole("button", { name: "Stay on this page" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull(), T);
    expect(router.state.location.pathname).toBe("/lan-ca");
    // Fetched again, it is the root core reported: saving it now keeps it. What was said of the
    // copy before is about the certificate fetched before, and goes with it.
    served.pem = PEM;
    await user.click(within(root).getByRole("button", { name: "Fetch it again" }));
    await waitFor(() => expect(root).toHaveTextContent("Its fingerprint is the one core reported."), T);
    expect(within(root).queryByRole("alert")).toBeNull();
    expect(within(root).queryByText("Copied.")).toBeNull();
    expect(calls.filter((c) => c.path === "/lanca/ca.pem")).toHaveLength(0);
    // The save asked for the certificate fetched before isn't this one's: nothing to confirm yet.
    expect(within(root).queryByRole("button", { name: "I saved the file" })).toBeNull();
    expect(root).toHaveTextContent("Leaving this page asks first until the root is copied, or saved and the save confirmed.");
    await user.click(within(root).getByRole("button", { name: /Save the new root/ }));
    expect(saved).toHaveLength(2);
    expect(await saved[1]!.blob.text()).toBe(PEM);
    await user.click(within(root).getByRole("button", { name: "I saved the file" }));
    expect(root).toHaveTextContent(/You have the root: install it/);
    await user.click(screen.getByRole("link", { name: "UniFi Devices" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/unifi-devices"), T);
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("an answer with more than one certificate is not taken: nothing to save or copy, and it is fetched again on request", async () => {
    vi.stubGlobal("crypto", webcrypto);
    const user = userEvent.setup();
    const saved = captureDownloads();
    const { served } = rotatingCore({ pem: PEM + OTHER_PEM });
    renderApp("/lan-ca");
    await rotate(user);
    const root = within(await screen.findByTestId("lanca-rotated", undefined, T)).getByTestId("lanca-new-root");
    await waitFor(() => expect(root).toHaveTextContent("The new root could not be fetched (the answer holds 2 certificates, not the one root)."), T);
    expect(within(root).queryByRole("button", { name: /Save the new root/ })).toBeNull();
    expect(within(root).queryByRole("button", { name: /Copy the new root/ })).toBeNull();
    // The root alone, with text around it: what is saved is that certificate, as checked.
    served.pem = `core's root\r\n${PEM.replace(/\n/g, "\r\n")}`;
    await user.click(within(root).getByRole("button", { name: "Fetch it again" }));
    await waitFor(() => expect(root).toHaveTextContent("Its fingerprint is the one core reported."), T);
    await user.click(within(root).getByRole("button", { name: /Save the new root/ }));
    expect(saved).toHaveLength(1);
    expect(await saved[0]!.blob.text()).toBe(PEM);
  });

  it("a Copy that finishes after the certificate was fetched again says nothing and keeps nothing, worked or not", async () => {
    vi.stubGlobal("crypto", webcrypto);
    const user = userEvent.setup();
    const third = `-----BEGIN CERTIFICATE-----\n${Buffer.from("a third root").toString("base64")}\n-----END CERTIFICATE-----\n`;
    const { served } = rotatingCore({ pem: OTHER_PEM });
    const { router } = renderApp("/lan-ca");
    await rotate(user);
    const root = within(await screen.findByTestId("lanca-rotated", undefined, T)).getByTestId("lanca-new-root");
    await within(root).findByRole("alert", undefined, T);
    // The clipboard answers only when the test says so.
    const writes: ((ok: boolean) => void)[] = [];
    vi.spyOn(navigator.clipboard, "writeText").mockImplementation(() => new Promise<void>((done, fail) => writes.push((ok) => (ok ? done() : fail(new Error("not allowed"))))));
    const refetchedTo = async (pem: string, text: RegExp | string) => {
      served.pem = pem;
      await user.click(within(root).getByRole("button", { name: "Fetch it again" }));
      await waitFor(() => expect(root).toHaveTextContent(text), T);
    };
    // A refusal for the certificate fetched before: not shown with the one held now.
    await user.click(within(root).getByRole("button", { name: /Copy the new root/ }));
    await refetchedTo(third, `SHA256:${createHash("sha256").update(Buffer.from("a third root")).digest("hex")}`);
    await act(async () => writes.shift()!(false));
    expect(root).not.toHaveTextContent("The browser did not allow copying");
    // A success for a mismatched certificate, finishing once the root core reported is held: not
    // shown, and the root isn't taken as kept.
    await user.click(within(root).getByRole("button", { name: /Copy the new root/ }));
    await refetchedTo(PEM, "Its fingerprint is the one core reported.");
    await act(async () => writes.shift()!(true));
    expect(within(root).queryByText("Copied.")).toBeNull();
    expect(root).toHaveTextContent("Leaving this page asks first until the root is copied, or saved and the save confirmed.");
    // A Copy of this certificate the browser refuses: said, and nothing is kept.
    await user.click(within(root).getByRole("button", { name: /Copy the new root/ }));
    await act(async () => writes.shift()!(false));
    expect(await within(root).findByText("The browser did not allow copying: save the file instead.", undefined, T)).toBeInTheDocument();
    expect(root).toHaveTextContent("Leaving this page asks first until the root is copied, or saved and the save confirmed.");
    // A second Copy makes the first one's answer obsolete too.
    await user.click(within(root).getByRole("button", { name: /Copy the new root/ }));
    await user.click(within(root).getByRole("button", { name: /Copy the new root/ }));
    await act(async () => writes.shift()!(false));
    expect(root).not.toHaveTextContent("The browser did not allow copying");
    await act(async () => writes.shift()!(true));
    expect(await within(root).findByText("Copied.", undefined, T)).toBeInTheDocument();
    expect(root).toHaveTextContent(/You have the root: install it/);
    await user.click(screen.getByRole("link", { name: "UniFi Devices" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/unifi-devices"), T);
  });

  it("a certificate this browser can't check is offered, and saving it still asks before leaving", async () => {
    vi.stubGlobal("crypto", {});
    try {
      const user = userEvent.setup();
      captureDownloads();
      rotatingCore();
      const { router } = renderApp("/lan-ca");
      await rotate(user);
      const root = within(await screen.findByTestId("lanca-rotated", undefined, T)).getByTestId("lanca-new-root");
      await waitFor(() => expect(root).toHaveTextContent(/can't compute its fingerprint here; compare it with the fingerprint above/), T);
      expect(within(root).queryByRole("button", { name: "Fetch it again" })).toBeNull();
      await user.click(within(root).getByRole("button", { name: /Save the new root/ }));
      expect(root).toHaveTextContent("Leaving this page keeps asking: the certificate held isn't known to be the root core reported.");
      expect(within(root).queryByRole("button", { name: "I saved the file" })).toBeNull();
      await user.click(screen.getByRole("link", { name: "UniFi Devices" }));
      const ask = await screen.findByRole("alertdialog", { name: "Leave without the new root?" }, T);
      expect(ask).toHaveTextContent("This page can't check the certificate it holds against that root: compare its fingerprint when you install it.");
      await user.click(within(ask).getByRole("button", { name: "Leave anyway" }));
      await waitFor(() => expect(router.state.location.pathname).toBe("/unifi-devices"), T);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("with certificate files, the root is offered for the devices and leaving asks nothing", async () => {
    const user = userEvent.setup();
    captureDownloads();
    rotatingCore({ web: { tls: "file", cert_file: "/etc/picket/web.crt", key_file: "/etc/picket/web.key" } });
    const { router } = renderApp("/lan-ca");
    await rotate(user);
    const done = await screen.findByTestId("lanca-rotated", undefined, T);
    await user.click(await within(done).findByRole("button", { name: /Save the new root/ }, T));
    // This browser doesn't need the root to reach core: there is no save to confirm.
    expect(within(done).queryByRole("button", { name: "I saved the file" })).toBeNull();
    expect(done).not.toHaveTextContent(/on this browser now/);
    expect(within(done).queryByRole("list", { name: "Ways back in after the change" })).toBeNull();
    await user.click(screen.getByRole("link", { name: "UniFi Devices" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/unifi-devices"), T);
  });

  it("a root replaced by a change made elsewhere is fetched and held too", async () => {
    let state: SettingsView = FRESH;
    const { calls } = mockApi([
      { method: "GET", path: "/settings", body: () => state },
    ]);
    renderApp("/lan-ca");
    await screen.findByRole("region", { name: "Current root" }, T);
    expect(screen.queryByTestId("lanca-replaced")).toBeNull();
    expect(calls.filter((c) => c.path === "/lanca/ca.pem")).toHaveLength(0);
    state = rotatedTo();
    act(() => socket().open());
    act(() => socket().emit(lancaEvent("rotated")));
    const replaced = await screen.findByTestId("lanca-replaced", undefined, T);
    expect(replaced).toHaveTextContent(/The LAN CA has a new root since this page opened/);
    expect(replaced).toHaveTextContent(state.lanca.fingerprint);
    await within(replaced).findByRole("button", { name: /Save the new root/ }, T);
    expect(screen.queryByTestId("lanca-rotated")).toBeNull();
  });
});

/** The edges' name set, so it doesn't follow the zones. */
const SET: SettingsView = { ...FRESH, stored: [...FRESH.stored, "edge_dns.name"] };

describe("names in use the new zones would not cover", () => {
  it("finds the edges' name when it is set and core's own names, and says when this page is open under one", () => {
    expect(uncoveredNames(["home.arpa", "lan.example"], { names: ["picket.home.arpa"] }, "dns.home.arpa", "picket.home.arpa")).toEqual([]);
    expect(uncoveredNames(["LAN.example."], { names: ["picket.home.arpa", "picket.lan.example"] }, "dns.home.arpa", "Picket.Home.Arpa")).toEqual([
      { name: "dns.home.arpa", use: "edges", here: false },
      { name: "picket.home.arpa", use: "web", here: true },
    ]);
    expect(uncoveredNames(["lan.example"], { names: ["picket.home.arpa"] }, null, "192.168.1.2")).toEqual([{ name: "picket.home.arpa", use: "web", here: false }]);
  });

  it("says the edges' name changes with the first zone while it isn't set", async () => {
    expect(edgeRename(FRESH, ["home.arpa", "lan.example"])).toBeNull();
    expect(edgeRename(SET, ["lan.example"])).toBeNull();
    const user = userEvent.setup();
    mockApi([{ method: "GET", path: "/settings", body: FRESH }]);
    renderApp("/lan-ca");
    const zones = await screen.findByLabelText("Zones", undefined, T);
    await user.type(zones, "lan.example{Enter}");
    await user.click(within(zones.parentElement!).getByRole("button", { name: /home\.arpa/ }));
    expect(await screen.findByText(/name for encrypted DNS changes from dns\.home\.arpa to dns\.lan\.example/, undefined, T)).toBeInTheDocument();
  });

  it("says core's own name changes with the first zone while it has none set", () => {
    expect(coreRename(FRESH, ["home.arpa", "lan.example"])).toBeNull();
    expect(coreRename(withWeb(FRESH, { names: ["ui.home.arpa"] }), ["lan.example"])).toBeNull();
    const core = coreRename(withWeb(FRESH, { names: [] }), ["LAN.example."]);
    expect(core).toEqual({ from: "picket.home.arpa", to: "picket.lan.example" });
    expect(rotationSteps({ tls: "off" }, null, core).join(" ")).toContain("Core's own name changes from picket.home.arpa to picket.lan.example");
  });

  it("lists them with where to rename each, and offers no change core would refuse", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "GET", path: "/settings", body: withWeb(SET, { names: ["picket.home.arpa"] }) }]);
    renderApp("/lan-ca");
    const zones = await screen.findByLabelText("Zones", undefined, T);
    await user.type(zones, "lan.example{Enter}");
    await waitFor(() => expect(screen.getByRole("button", { name: /Change zones/ })).toBeEnabled(), T);
    expect(screen.queryByTestId("lanca-uncovered")).toBeNull();
    // Without home.arpa, the names under it have no zone.
    await user.click(within(zones.parentElement!).getByRole("button", { name: /home\.arpa/ }));
    const uncovered = await screen.findByTestId("lanca-uncovered", undefined, T);
    const names = within(within(uncovered).getByRole("list", { name: "Names to move first" })).getAllByRole("listitem");
    expect(names).toHaveLength(2);
    expect(names[0]).toHaveTextContent("dns.home.arpa: the edges' name for encrypted DNS");
    expect(within(names[0]!).getByRole("link", { name: "Settings, Web and access" })).toHaveAttribute("href", "/settings/web");
    expect(names[1]).toHaveTextContent("picket.home.arpa: one of core's own names");
    expect(within(names[1]!).getByRole("link", { name: "Settings, Web and access" })).toHaveAttribute("href", "/settings/web");
    expect(uncovered).toHaveTextContent(/add the new zone next to the old one, rename, then remove the old zone/);
    const button = screen.getByRole("button", { name: /Change zones/ });
    expect(button).toBeDisabled();
    expect(button).toHaveAccessibleDescription("Rename the names listed above first.");
    expect(mutations(calls)).toHaveLength(0);
  });
});

describe("the page", () => {
  it("shows the edges' certificates apart from what devices trust, and says device trust is not known", async () => {
    mockApi([{ method: "GET", path: "/settings", body: ROTATING }]);
    renderApp("/lan-ca");
    const edges = await screen.findByRole("region", { name: "Edge certificates" }, T);
    expect(within(edges).getByRole("table", { name: "Certificates, by edge" })).toBeInTheDocument();
    expect(edges).toHaveTextContent(/whether a device trusts the root is not part of it/);
    // Nothing there holds a change up, and an edge that stays behind has an alert of its own.
    expect(edges).toHaveTextContent("Nothing here holds up a zones change.");
    expect(within(edges).getByRole("link", { name: /isn't from the current LAN CA root/ })).toHaveAttribute("href", expect.stringContaining("kind=lanca_listener_other_root"));
    const trust = screen.getByRole("region", { name: "Device trust" });
    expect(trust).toHaveTextContent(/Picket can't see which devices trust the root: that is not known here/);
    expect(trust).toHaveTextContent("dns.home.arpa: a device that uses it needs the root");
    expect(within(trust).queryByRole("table")).toBeNull();
    // The fingerprint is whole, to compare character by character.
    expect(within(screen.getByRole("region", { name: "Current root" })).getByText(ROTATING.lanca.fingerprint)).toBeInTheDocument();
  });

  it("says so when no edge has a certificate, without a table", async () => {
    mockApi([{ method: "GET", path: "/settings", body: { ...FRESH, lanca: { ...FRESH.lanca, listeners: [] } } }]);
    renderApp("/lan-ca");
    const edges = await screen.findByRole("region", { name: "Edge certificates" }, T);
    expect(edges).toHaveTextContent("No edge has a certificate to report");
    expect(within(edges).queryByRole("table")).toBeNull();
  });

  it("a zones draft asks before the page is left; Keep editing keeps it", async () => {
    // (Was: the LAN CA tab of Settings kept its draft while another settings tab showed.)
    const user = userEvent.setup();
    mockApi([{ method: "GET", path: "/settings", body: FRESH }]);
    const { router } = renderApp("/lan-ca");
    const zones = await screen.findByLabelText("Zones", undefined, T);
    await user.type(zones, "lan.example{Enter}");
    await user.click(screen.getByRole("link", { name: "UniFi Devices" }));
    const ask = await screen.findByRole("alertdialog", { name: "Discard your changes?" }, T);
    await user.click(within(ask).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull(), T);
    expect(router.state.location.pathname).toBe("/lan-ca");
    expect(within(zones.parentElement!).getByText("lan.example")).toBeVisible();
    // Undone, nothing is asked.
    await user.click(screen.getByRole("button", { name: "Undo" }));
    await user.click(screen.getByRole("link", { name: "UniFi Devices" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/unifi-devices"), T);
  });

  it("links the Identity tab's LAN CA to it", async () => {
    mockApi();
    renderApp("/settings/identity");
    // The sidebar has the page too: the link in the tab's text.
    const tab = await screen.findByRole("tabpanel", { name: "Identity" }, T);
    expect(await within(tab).findByRole("link", { name: "LAN CA" }, T)).toHaveAttribute("href", "/lan-ca");
  });

  it("its old address under Settings leads to the page", async () => {
    mockApi([{ method: "GET", path: "/settings", body: FRESH }]);
    const { router } = renderApp("/settings?tab=lanca");
    await screen.findByRole("region", { name: "Current root" }, T);
    expect(router.state.location.pathname).toBe("/lan-ca");
  });

  it("is in the sidebar under Network", async () => {
    mockApi();
    renderApp("/networks");
    const links = await screen.findAllByRole("link", { name: "LAN CA" }, T);
    expect(links.length).toBeGreaterThan(0);
    for (const l of links) expect(l).toHaveAttribute("href", "/lan-ca");
  });
});
