// How settings refer to a stored secret (#122).
import { describe, expect, it } from "vitest";
import { schemedReference, schemedSecretOf, secretNameOf, secretReference } from "./secret-refs";

describe("secret references", () => {
  it("map a secret's name to the reference a setting stores, and back only from exactly one reference", () => {
    expect(secretReference("github_token")).toBe("${secret:github_token}");
    expect(secretNameOf("${secret:github_token}")).toBe("github_token");
    expect(secretNameOf("Bearer ${secret:github_token}")).toBeNull();
    expect(secretNameOf("${secret:Bad Name}")).toBeNull();
    expect(secretNameOf("plain")).toBeNull();
    expect(secretNameOf(null)).toBeNull();
  });

  it("read and write a credential header's scheme word before its secret", () => {
    expect(schemedSecretOf("Bearer ${secret:api_key}")).toEqual({ scheme: "Bearer", name: "api_key" });
    expect(schemedSecretOf("${secret:api_key}")).toEqual({ scheme: "", name: "api_key" });
    expect(schemedSecretOf("Bearer token-typed-here")).toBeNull();
    expect(schemedSecretOf("Two words ${secret:k}")).toBeNull();
    expect(schemedReference("Basic", "creds")).toBe("Basic ${secret:creds}");
    expect(schemedReference("  ", "creds")).toBe("${secret:creds}");
  });
});
