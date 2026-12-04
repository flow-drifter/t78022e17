import { describe, expect, it } from "vitest";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import { handle } from "./api";
import { seed } from "./seed";

describe("the demo Secrets endpoint", () => {
  it("lists stored secrets with their source and edge deliveries after a write", () => {
    const state = seed({ ...wave5, ...core });
    const query = new URLSearchParams();
    const saved = handle(state, "PUT", "/secrets/example_key", query, { value: "demo value" });
    expect(saved.status).toBe(204);
    const list = handle(state, "GET", "/secrets", query, undefined);
    expect(list.status).toBe(200);
    expect(list.body).toMatchObject({
      items: expect.arrayContaining([
        { name: "example_key", has_value: true, source: "local", writable: true, reference: "${secret:example_key}", edges: [] },
      ]),
    });
  });
});
