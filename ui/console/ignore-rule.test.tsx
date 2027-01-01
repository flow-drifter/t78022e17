// Ignoring a rule and ignore bundles in the demo.
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { KIDS_BUNDLE, KIDS_VIDEO } from "../demo/ids";
import { BundleDetails } from "./details";
import { acceptsMember } from "./feed-files";
import { IgnoreRule } from "./ignore-rule";
import type { DetailProps } from "./inventory";
import { preset, session, type Session } from "./model";
import { QueryActions } from "./query";

const link = () => ({ href: "#", onClick: () => {} });
function makeCtx(demo: Session, tab = "Overview"): DetailProps {
  return {
    data: demo.read(), demo, go: Object.assign(() => {}, { link, list: () => {} }), changed: vi.fn(), range: preset(24), tab,
    setTab: Object.assign(() => {}, { link }), openTrial: () => {}, createDependency: () => {}, duplicate: link,
    healthSource: ["", () => {}], nameDraft: ["", () => {}], overridesOnly: false, toggleOverrides: () => {},
  };
}
const LIST = "hagezi-adblock-light";
const blocked = (demo: Session, name: string) => demo.explain("block-common", { qname: name, qtype: "A" }).outcome;

afterEach(cleanup);

describe("ignoring a provider's rule", () => {
  it("unblocks the name, and is there once saved", () => {
    const demo = session();
    const log = demo.read().queries.find((q) => q.decision === "block" && q.qname === "ads.example.net");
    expect(blocked(demo, "ads.example.net")).toBe("block");
    const { unmount } = render(<QueryActions log={log!} ctx={makeCtx(demo)} />);
    fireEvent.click(screen.getByRole("button", { name: "Ignore this rule" }));
    expect(screen.getByText("1 rule in 1 feed")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Comment (optional)"), { target: { value: "Breaks the shop" } });
    fireEvent.click(screen.getByRole("button", { name: "Ignore rule" }));
    expect(demo.read().rules.some((r) => r.feed === "manual-ignore" && r.text === "ads.example.net  # Breaks the shop")).toBe(true);
    expect(blocked(demo, "ads.example.net")).toBe("none");
    unmount();
    render(<QueryActions log={log!} ctx={makeCtx(demo)} />);
    fireEvent.click(screen.getByRole("button", { name: "Ignore this rule" }));
    expect(screen.getByText("Already ignored")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Ignore rule" })).toBeDisabled();
  });

  it("warns of a rule that still blocks the name", () => {
    const demo = session();
    demo.addRule("manual-block", "||example.net^");
    render(<IgnoreRule ctx={makeCtx(demo)} feed={LIST} rule="||ads.example.net^" bundle="block-common" name="ads.example.net" />);
    fireEvent.click(screen.getByRole("button", { name: "Ignore this rule" }));
    expect(screen.getByText("It stays blocked").closest(".note")).toHaveTextContent("||example.net^ in Manual block also blocks this name.");
  });

  it("isn't offered for a rule of a manual feed, nor where the bundle has no ignore bundle", () => {
    const demo = session();
    expect(demo.previewIgnore({ feed: KIDS_VIDEO, rule: "||videos.example.tv^", bundle: KIDS_BUNDLE }).reason).toBe("manual_rule");
    const { name, feeds } = demo.read().bundles.find((b) => b.id === "block-common")!;
    demo.editBundle("block-common", name, { feeds, ignore: { bundle: null } });
    expect(demo.previewIgnore({ feed: LIST, rule: "||ads.example.net^", bundle: "block-common" }).reason).toBe("no_ignore_bundle");
  });
});

describe("an ignore bundle", () => {
  it("shows its feeds and who uses it", () => {
    const demo = session();
    const ctx = makeCtx(demo);
    render(<BundleDetails b={ctx.data.bundles.find((b) => b.id === "ignore-common")!} ctx={ctx} />);
    expect(screen.getByRole("link", { name: /Manual ignore/ })).toBeInTheDocument();
    expect(screen.getByText("Common blocks")).toBeInTheDocument();
    expect(screen.queryByText("Kids: video and social")).toBeNull();
    expect(screen.queryByRole("button", { name: "Build now" })).toBeNull();
  });

  it("takes only a person's own feeds", () => {
    const { feeds } = session().read();
    const taken = feeds.filter((f) => acceptsMember("ignore", f));
    expect(taken.map((f) => f.id)).toContain("manual-ignore");
    expect(taken.filter((f) => f.provider || f.picket || f.format === "misp-warninglist")).toEqual([]);
  });
});
