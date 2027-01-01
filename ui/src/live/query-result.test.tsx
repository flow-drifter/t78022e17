import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { QueryResult } from "./query-result";

describe("a query's result", () => {
  it.each([
    { decision: "allow", rcode: "NOERROR", text: "Allowed", tone: "green" },
    { decision: "allow", rcode: "SERVFAIL", text: "Allowed, failed upstream", tone: "amber" },
    { decision: "allow", rcode: "NOERROR", answer: { blocked: false }, text: "Allowed", tone: "green" },
    { decision: "allow", rcode: "NXDOMAIN", answer: { blocked: true }, text: "Allowed, blocked upstream", tone: "amber" },
    { decision: "allow", rcode: "SERVFAIL", answer: { blocked: true }, text: "Allowed, blocked upstream", tone: "amber" },
    { decision: "servfail", rcode: "SERVFAIL", text: "Failed", tone: "violet" },
    { decision: "block", rcode: "NXDOMAIN", text: "Blocked", tone: "red" },
  ])("says $text for $decision with $rcode", ({ text, tone, ...record }) => {
    render(<QueryResult record={record} />);
    expect(screen.getByText(text)).toHaveClass(tone);
  });
});
