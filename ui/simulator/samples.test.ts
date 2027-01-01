import { beforeEach, expect, test } from "vitest";
import { keepChoice, readChoice, withoutChoice } from "./samples";
import { HOUR } from "./time";

const NOW = Date.parse("2027-01-01T12:00:00Z");

beforeEach(() => localStorage.clear());

test("the browser keeps the choice, and the address goes before it", () => {
  expect(readChoice("", localStorage, NOW)).toEqual({ sample: "basic", faults: new Set(), startedAt: NOW });
  keepChoice({ sample: "full", faults: new Set(["reads"]), startedAt: NOW }, localStorage);
  expect(readChoice("", localStorage, NOW + HOUR)).toEqual({ sample: "full", faults: new Set(["reads"]), startedAt: NOW });
  expect(readChoice("?sample=new&faults=", localStorage, NOW + HOUR)).toEqual({ sample: "new", faults: new Set(), startedAt: NOW + HOUR });
});

test("the sample data starts anew after some hours, so that its alerts stay recent", () => {
  keepChoice({ sample: "full", faults: new Set(), startedAt: NOW }, localStorage);
  expect(readChoice("", localStorage, NOW + 7 * HOUR)).toMatchObject({ sample: "full", startedAt: NOW + 7 * HOUR });
});

test("it is the basic sample where nothing usable is kept, or the browser refuses its storage", () => {
  localStorage.setItem("picket.demo", '{"sample":"toString","faults":["constructor"],"startedAt":"soon"}');
  expect(readChoice("?sample=__proto__", localStorage, NOW)).toEqual({ sample: "basic", faults: new Set(), startedAt: NOW });
  localStorage.setItem("picket.demo", "not JSON");
  expect(readChoice("", localStorage, NOW).sample).toBe("basic");
  const refusing = { getItem: () => { throw new Error("denied"); }, setItem: () => { throw new Error("denied"); } } as unknown as Storage;
  expect(readChoice("", refusing, NOW).sample).toBe("basic");
  expect(() => keepChoice({ sample: "full", faults: new Set(), startedAt: NOW }, refusing)).not.toThrow();
  expect(readChoice("", undefined, NOW).sample).toBe("basic");
});

test("an address loses only the choice", () => {
  expect(withoutChoice({ pathname: "/feeds", search: "?sample=full&q=ads&faults=reads", hash: "" })).toBe("/feeds?q=ads");
  expect(withoutChoice({ pathname: "/", search: "?sample=full", hash: "" })).toBe("/");
});
