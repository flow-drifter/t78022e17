// The mark of something disabled on a link, which the console and the demo share.
import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { LinkRow } from "./primitives";
import type { Go } from "./routes";

const go = Object.assign(() => {}, { link: () => ({ href: "#", onClick: () => {} }) }) as unknown as Go;

it("reads a link's mark with its name, after the kind where the link says one", () => {
  render(
    <>
      <LinkRow go={go} page="feeds" label="Ads" meta="Feed" disabled />
      <LinkRow go={go} page="networks" label="Guests" disabled />
      <LinkRow go={go} page="feeds" label="Malware" meta="Feed" disabled={false} />
      <LinkRow go={go} page="networks" label="Home" />
    </>,
  );
  const names = screen.getAllByRole("link").map((a) => a.textContent);
  expect(names).toEqual(["AdsFeed · Disabled", "Guests Disabled", "MalwareFeed", "Home"]);
});
