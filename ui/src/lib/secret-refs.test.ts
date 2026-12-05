// How settings refer to a stored secret, and how the UI speaks of it without the syntax (#122).
import { describe, expect, it } from "vitest";
import { fieldSecretKind, headerSecretKind, schemedReference, schemedSecretOf, secretNameOf, secretReference, withoutSecretSyntax } from "./secret-refs";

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

  it("say which headers always take a secret: credentials, and all but the literal ones where a module takes only references", () => {
    const lookup = "Request headers; values may reference secrets as `${secret:name}`.";
    const feed = "Extra request headers. Any header but `Accept`, `Accept-Language`, `Cache-Control`,\n`Content-Type`, `Pragma` and `User-Agent` takes only `${secret:name}` references.";
    expect(["Authorization", "cookie", "X-Api-Key", "Proxy-Authorization"].map((h) => headerSecretKind(h, lookup))).toEqual(["secret", "secret", "secret", "secret"]);
    expect(headerSecretKind("X-Tenant", lookup)).toBe("text-or-secret");
    expect(headerSecretKind("X-Tenant", feed)).toBe("secret");
    expect(headerSecretKind("User-Agent", feed)).toBe("text-or-secret");
  });

  it("say a field is text or a secret only where its description offers both", () => {
    expect(fieldSecretKind("A read-only GitHub token, as `${secret:name}`; sent to GitHub only.")).toBe("secret");
    expect(fieldSecretKind("`${secret:name}`.")).toBe("secret");
    expect(fieldSecretKind("An access key id allowed `sqs:ReceiveMessage` and `sqs:DeleteMessage` on that queue\nonly: 16 to 128 letters and digits, or `${secret:name}`.")).toBe("text-or-secret");
  });

  it("put core's descriptions in the UI's words, without the reference syntax", () => {
    expect(withoutSecretSyntax("A read-only GitHub token, as `${secret:name}`; sent to GitHub only.")).toBe("A read-only GitHub token from a stored secret; sent to GitHub only.");
    expect(withoutSecretSyntax("A token ,  as `${secret:a}` or, as `${secret:b}`.")).toBe("A token from a stored secret or from a stored secret.");
    expect(withoutSecretSyntax("Request headers; values may reference secrets as `${secret:name}`.")).toBe("Request headers; may use stored secrets.");
    expect(withoutSecretSyntax("Any header but `Accept` takes only `${secret:name}` references; headers go to the URL's host only.")).toBe("Any header but `Accept` takes only stored secrets; headers go to the URL's host only.");
    expect(withoutSecretSyntax("`${secret:name}`.")).toBe("A stored secret.");
    expect(withoutSecretSyntax("The AWS keys take only `${secret:name}` references.")).toBe("The AWS keys take only stored secrets.");
    expect(withoutSecretSyntax("Plain words.")).toBe("Plain words.");
  });

  it("reads a long hostile description in linear time", () => {
    // A run of spaces not followed by "as": a pattern that starts with optional spaces would try
    // again from every one of them.
    const spaces = " ".repeat(100_000);
    const commas = ",".repeat(50_000);
    const started = performance.now();
    expect(withoutSecretSyntax("x" + spaces + "${secret")).toBe("x ${secret");
    expect(withoutSecretSyntax(commas + spaces + "as `${secret:n}`")).toBe(commas.slice(1) + " from a stored secret");
    expect(performance.now() - started).toBeLessThan(2000);
  });
});
