import { afterEach, describe, expect, it, vi } from "vitest";
import { hrefOf, pageAddress } from "./address";

const open = (address: string) => vi.stubGlobal("location", new URL(address));

afterEach(() => vi.unstubAllGlobals());

describe("the console's address", () => {
  it("is the path of a page that a server sends", () => {
    open("https://picket.example/feeds/f1/settings?q=ads#part");
    expect(pageAddress()).toMatchObject({ pathname: "/feeds/f1/settings", search: "?q=ads", hash: "#part" });
    expect(hrefOf("/feeds?q=ads")).toBe("/feeds?q=ads");
  });

  it("follows a \"#\" in a page opened from disk", () => {
    open("file:///C:/Users/me/Picket.html#/queries?q=what?&window=1h");
    expect(pageAddress()).toEqual({ pathname: "/queries", search: "?q=what?&window=1h", hash: "" });
    open("file:///tmp/Picket.html#/feeds");
    expect(pageAddress()).toEqual({ pathname: "/feeds", search: "", hash: "" });
    open("file:///tmp/Picket.html?sample=full");
    expect(pageAddress()).toEqual({ pathname: "/", search: "", hash: "" });
    expect(hrefOf("/feeds?q=ads")).toBe("#/feeds?q=ads");
  });
});
