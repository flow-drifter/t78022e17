import { describe, expect, it } from "vitest";
import type { FeedFormat } from "@/api/schema";
import { isFeedComment } from "./feed-source-lines";

describe("isFeedComment", () => {
  it.each<[string, FeedFormat[]]>([
    ["# note", ["adblock", "hosts", "plain"]],
    ["! note", ["adblock", "hosts", "plain"]],
    ["; note", ["hosts", "plain"]],
    ["##.ad", ["hosts", "plain"]],
    ["ads.example", []],
  ])("%s is a comment where Core reads one", (line, formats) => {
    const all: FeedFormat[] = ["adblock", "hosts", "plain"];
    expect(all.filter((format) => isFeedComment(line, format))).toEqual(formats);
  });
});
