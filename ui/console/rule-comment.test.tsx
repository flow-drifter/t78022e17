// The comment of a permanent rule in the demo.
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { parseList } from "./feed-files";
import type { DetailProps } from "./inventory";
import { preset, session, type Session } from "./model";
import { PermanentRule } from "./query";

const link = () => ({ href: "#", onClick: () => {} });
function makeCtx(demo: Session): DetailProps {
  return {
    data: demo.read(), demo, go: Object.assign(() => {}, { link, list: () => {} }), changed: vi.fn(), range: preset(24), tab: "Overview",
    setTab: Object.assign(() => {}, { link }), openTrial: () => {}, createDependency: () => {}, duplicate: link,
    healthSource: ["", () => {}], nameDraft: ["", () => {}], overridesOnly: false, toggleOverrides: () => {},
  };
}

afterEach(cleanup);

describe.each([
  { action: "allow", feed: "manual-allow", rule: "@@||github.com^", submit: "Add allow rule" },
  { action: "block", feed: "manual-block", rule: "||github.com^", submit: "Add block rule" },
] as const)("a permanent $action", ({ action, feed, rule, submit }) => {
  it("saves the comment, and knows the rule by itself", () => {
    const demo = session();
    const log = demo.read().queries.find((q) => q.profile === "default");
    const card = () => render(<PermanentRule ctx={makeCtx(demo)} action={action} name="github.com" log={log} />);
    card();
    fireEvent.click(screen.getByRole("button", { name: action === "allow" ? "Allow permanently" : "Block" }));
    fireEvent.change(screen.getByLabelText("Comment (optional)"), { target: { value: "False positive" } });
    fireEvent.click(screen.getByRole("button", { name: submit }));
    const saved = demo.read().rules.filter((r) => r.feed === feed && r.name === "github.com").map((r) => r.text);
    expect(saved).toEqual([`${rule}  # False positive`]);
    cleanup();
    card();
    expect(screen.getByRole("button", { name: "Rule added" })).toHaveAttribute("aria-disabled", "true");
  });
});

it("reads a list whose rules have comments", () => {
  const rules = parseList("||a.example^ # one\n203.0.113.0/24  # two\nb.example # three\n", "adblock");
  expect(rules.map(({ text, name }) => [text, name])).toEqual([
    ["||a.example^ # one", "a.example"],
    ["203.0.113.0/24  # two", ""],
    ["b.example # three", "b.example"],
  ]);
});
