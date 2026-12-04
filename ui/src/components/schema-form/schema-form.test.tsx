import * as React from "react";
import { describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { TooltipProvider } from "@/components/ui/tooltip";
import dns from "@/test/fixtures/dns-module-schema.json";
import { openapiRoot } from "@/lib/openapi";
import type { SchemaRoot } from "@/lib/schema";
import { SchemaForm, SecretPickerContext, insertReference, type SchemaFormProps, type SecretPickerProps } from "./schema-form";

const dnsRoot = dns as unknown as SchemaRoot;

/** A controlled form that records every value it emits. */
function Harness(props: Omit<SchemaFormProps, "value" | "onChange"> & { initial: unknown; onValue?: (v: unknown) => void }) {
  const [value, setValue] = React.useState<unknown>(props.initial);
  return (
    <TooltipProvider>
      <SchemaForm
        {...props}
        value={value}
        onChange={(v) => {
          setValue(v);
          props.onValue?.(v);
        }}
      />
    </TooltipProvider>
  );
}

describe("SchemaForm: module Config schemas", () => {
  it("renders every field of the schema with its label and description tooltip", () => {
    render(<Harness schema={dnsRoot} root={dnsRoot} initial={{ transport: "dot", servers: [] }} />);
    expect(screen.getByText("Transport")).toBeInTheDocument();
    expect(screen.getByText("Servers")).toBeInTheDocument();
    expect(screen.getByText("Qtype")).toBeInTheDocument();
    expect(screen.getByText("Rules")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "About Transport" })).toBeInTheDocument();
  });

  it("shows the x-picket-warning text while the field holds a listed value", () => {
    const { rerender } = render(<Harness schema={dnsRoot} root={dnsRoot} initial={{ transport: "udp", servers: [] }} />);
    expect(screen.getByRole("alert")).toHaveTextContent(/Plain DNS is unencrypted/);
    rerender(<Harness key="dot" schema={dnsRoot} root={dnsRoot} initial={{ transport: "doh", servers: [] }} />);
    expect(screen.queryByText(/Plain DNS is unencrypted/)).toBeNull();
  });

  it("adds array items from the item schema and edits their fields", async () => {
    const user = userEvent.setup();
    const onValue = vi.fn<(v: unknown) => void>();
    render(<Harness schema={dnsRoot} root={dnsRoot} initial={{ transport: "dot", servers: [] }} onValue={onValue} />);
    const servers = screen.getByText("Servers").closest("[data-field]") as HTMLElement;
    await user.click(within(servers).getByRole("button", { name: /add/i }));
    expect(onValue).toHaveBeenLastCalledWith(expect.objectContaining({ servers: [{ ip: "", port: null, tls_host: null, trust_store: null, path: null }] }));
    type ServerVal = { servers: { ip: string; port: number | null }[] };
    await user.type(within(servers).getByLabelText("Ip"), "9.9.9.9");
    expect((onValue.mock.lastCall?.[0] as ServerVal | undefined)?.servers[0]?.ip).toBe("9.9.9.9");
    // A nullable integer: empty means null, a number is a number.
    await user.type(within(servers).getByLabelText("Port"), "853");
    expect((onValue.mock.lastCall?.[0] as ServerVal | undefined)?.servers[0]?.port).toBe(853);
    await user.clear(within(servers).getByLabelText("Port"));
    expect((onValue.mock.lastCall?.[0] as ServerVal | undefined)?.servers[0]?.port).toBeNull();
  });

  it("toggles a nullable object between unset (null) and its defaults", async () => {
    const user = userEvent.setup();
    const onValue = vi.fn();
    render(<Harness schema={dnsRoot} root={dnsRoot} initial={{ transport: "dot", servers: [], self_test: null }} onValue={onValue} />);
    await user.click(screen.getByRole("checkbox", { name: "Set self_test" }));
    expect(onValue).toHaveBeenLastCalledWith(expect.objectContaining({ self_test: { name: "", expect: "block", cron: "" } }));
    expect(screen.getByLabelText("Cron")).toBeInTheDocument();
  });

  it("shows server-side errors by field path", () => {
    render(<Harness schema={dnsRoot} root={dnsRoot} initial={{ servers: [{ ip: "x" }] }} errors={{ "servers.0.ip": "not an IP address" }} />);
    const input = screen.getByLabelText("Ip");
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByText("not an IP address")).toBeInTheDocument();
  });

  it("renders descriptions and values as text, never HTML", () => {
    const schema = {
      type: "object",
      properties: { note: { type: "string", description: "<img src=x onerror=alert(1)> `code`" } },
    };
    const { container } = render(<Harness schema={schema} initial={{ note: "<b>bold</b>" }} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("b")).toBeNull();
    expect(screen.getByLabelText("Note")).toHaveValue("<b>bold</b>");
  });
});

describe("SchemaForm: entity schemas from the OpenAPI document", () => {
  it("shows a nullable number's schema default while it is omitted, and Not set once cleared to null", async () => {
    const user = userEvent.setup();
    const root: SchemaRoot = {
      components: { schemas: {} },
    };
    const schema = {
      type: "object",
      properties: { min_entries: { type: ["integer", "null"], default: 1 }, max_entries: { type: ["integer", "null"], default: null } },
    };
    render(<Harness schema={schema as never} root={root} initial={{}} />);
    const min = screen.getByLabelText("Min entries");
    expect(min).toHaveAttribute("placeholder", "1");
    expect(screen.getByLabelText("Max entries")).toHaveAttribute("placeholder", "Not set");
    await user.type(min, "5");
    await user.clear(min);
    expect(min).toHaveAttribute("placeholder", "Not set");
  });
  it("edits a list of strings as tags", async () => {
    const user = userEvent.setup();
    const onValue = vi.fn();
    render(<Harness schema={{ $ref: "#/components/schemas/ClientDef" }} root={openapiRoot} initial={{ name: "tv", macs: [], source_ips: [], tags: [] }} onValue={onValue} mode="create" />);
    const input = screen.getByLabelText("Source ips");
    await user.type(input, "192.168.1.0/24{Enter}");
    expect(onValue).toHaveBeenLastCalledWith(expect.objectContaining({ source_ips: ["192.168.1.0/24"] }));
    await user.click(screen.getByRole("button", { name: "Remove 192.168.1.0/24" }));
    expect(onValue).toHaveBeenLastCalledWith(expect.objectContaining({ source_ips: [] }));
  });

  it("renders the selected variant of a tagged union and its fields", () => {
    render(<Harness schema={{ $ref: "#/components/schemas/FeedProviderDef" }} root={openapiRoot} initial={{ trigger: { kind: "cron", cron: "5 * * * *", jitter: "0s", min_interval: "2m" } }} />);
    expect(screen.getByLabelText("Cron")).toHaveValue("5 * * * *");
    expect(screen.queryByLabelText("Queue url")).toBeNull();
  });

  it("switches a union's variant, keeping the fields both share", async () => {
    const user = userEvent.setup();
    const onValue = vi.fn<(v: unknown) => void>();
    render(<Harness schema={{ $ref: "#/components/schemas/FeedProviderDef" }} root={openapiRoot} initial={{ trigger: { kind: "dynamic", min_interval: "5m" } }} onValue={onValue} />);
    await user.click(screen.getByRole("combobox", { name: "trigger: kind" }));
    await user.click(await screen.findByRole("option", { name: "cron" }));
    expect(onValue.mock.lastCall?.[0]).toMatchObject({ trigger: { kind: "cron", min_interval: "5m", cron: "" } });
  });

  it("shows read-only fields as text in edit mode and hides them when creating", () => {
    const value = { id: "hagezi-tif", name: "TIF", provider: "hagezi", file: "adblock/tif.txt", format: "adblock" };
    const { unmount } = render(<Harness schema={{ $ref: "#/components/schemas/FeedDef" }} root={openapiRoot} initial={value} mode="edit" />);
    expect(screen.getByText("adblock/tif.txt")).toBeInTheDocument();
    expect(screen.queryByLabelText("File")).toBeNull();
    unmount();
    render(<Harness schema={{ $ref: "#/components/schemas/FeedDef" }} root={openapiRoot} initial={{}} mode="create" />);
    expect(screen.queryByText("Provider")).toBeNull();
  });

  it("uses overrides for custom widgets, keeping the default available", () => {
    render(
      <Harness
        schema={{ $ref: "#/components/schemas/ProfileDef" }}
        root={openapiRoot}
        initial={{ id: "kids", block: ["block-common"] }}
        overrides={{ block: ({ value }) => <div data-testid="bundle-picker">{(value as string[]).join(",")}</div> }}
      />,
    );
    expect(screen.getByTestId("bundle-picker")).toHaveTextContent("block-common");
  });
});

describe("SchemaForm: fields that take a secret reference (#122)", () => {
  const schema = {
    type: "object",
    properties: {
      token: { type: "string", description: "A read-only token, as `${secret:name}`." },
      url: { type: "string" },
      headers: { type: "object", description: "Request headers; values may reference secrets as `${secret:name}`.", additionalProperties: { type: "string" } },
      labels: { type: "object", additionalProperties: { type: "string" } },
    },
  };
  /** A picker that offers one reference, as the page's would. */
  const picker = (p: SecretPickerProps) => (
    <button type="button" onClick={() => p.onPick("${secret:api_key}")}>
      Use a secret for {p.label}
    </button>
  );

  it("shows the page's picker beside a field whose description says it takes one, and beside each value of such a map, never by a field's name", async () => {
    const user = userEvent.setup();
    const values: unknown[] = [];
    render(
      <SecretPickerContext.Provider value={picker}>
        <Harness schema={schema} root={schema as SchemaRoot} initial={{ token: "", url: "", headers: { Authorization: "Bearer " }, labels: { secret: "x" } }} onValue={(v) => values.push(v)} />
      </SecretPickerContext.Provider>,
    );
    expect(screen.getAllByRole("button", { name: /^Use a secret for/ }).map((b) => b.textContent)).toEqual(["Use a secret for Token", "Use a secret for Headers: Authorization"]);
    await user.click(screen.getByRole("button", { name: "Use a secret for Token" }));
    expect(values.at(-1)).toMatchObject({ token: "${secret:api_key}" });
    // After the text typed before it.
    await user.click(screen.getByRole("button", { name: "Use a secret for Headers: Authorization" }));
    expect(values.at(-1)).toMatchObject({ headers: { Authorization: "Bearer ${secret:api_key}" } });
    // A reference shows as typed, not hidden like a password.
    expect(screen.getByLabelText("Token")).toHaveAttribute("type", "text");
  });

  it("shows no picker where the page gives none", () => {
    render(<Harness schema={schema} root={schema as SchemaRoot} initial={{ token: "", headers: { a: "" } }} />);
    expect(screen.queryByRole("button", { name: /^Use a secret for/ })).toBeNull();
  });

  it("puts a reference in place of the one there, after text that ends in a space, or in place of the value", () => {
    expect(insertReference("", "${secret:b}")).toBe("${secret:b}");
    expect(insertReference("${secret:a}", "${secret:b}")).toBe("${secret:b}");
    expect(insertReference("Bearer ${secret:a}", "${secret:b}")).toBe("Bearer ${secret:b}");
    expect(insertReference("Bearer ", "${secret:b}")).toBe("Bearer ${secret:b}");
    expect(insertReference("pasted-token", "${secret:b}")).toBe("${secret:b}");
    expect(insertReference("${secret:a}:${secret:c}", "${secret:b}")).toBe("${secret:b}");
    // `$` patterns in a name are taken as written.
    expect(insertReference("${secret:a}", "${secret:$&}")).toBe("${secret:$&}");
  });

  it("lets a map add keys that exist on Object.prototype", async () => {
    const user = userEvent.setup();
    const onValue = vi.fn<(v: unknown) => void>();
    const mapSchema = {
      type: "object",
      properties: {
        labels: { type: "object", additionalProperties: { type: "string" } },
      },
    };
    render(<Harness schema={mapSchema} root={mapSchema as SchemaRoot} initial={{ labels: {} }} onValue={onValue} />);
    const keyInput = screen.getByRole("textbox", { name: "New key" });
    const addButton = screen.getByRole("button", { name: "Add" });
    await user.type(keyInput, "constructor");
    expect(addButton).toBeEnabled();
    await user.click(addButton);
    await user.type(keyInput, "toString");
    expect(addButton).toBeEnabled();
    await user.click(addButton);
    const last = onValue.mock.lastCall?.[0] as { labels: Record<string, string> } | undefined;
    expect(Object.hasOwn(last?.labels ?? {}, "constructor")).toBe(true);
    expect(Object.hasOwn(last?.labels ?? {}, "toString")).toBe(true);
  });

  it("renders a root-level map with Object.prototype keys without reading inherited overrides/labels/errors", async () => {
    const user = userEvent.setup();
    const onValue = vi.fn<(v: unknown) => void>();
    const rootMapSchema = { type: "object", additionalProperties: { type: "string" } };
    render(<Harness schema={rootMapSchema} root={rootMapSchema as SchemaRoot} initial={{}} onValue={onValue} />);
    const keyInput = screen.getByRole("textbox", { name: "New key" });
    const addButton = screen.getByRole("button", { name: "Add" });
    await user.type(keyInput, "constructor");
    await user.click(addButton);
    await user.type(keyInput, "toString");
    await user.click(addButton);
    const last = onValue.mock.lastCall?.[0] as Record<string, string> | undefined;
    expect(Object.hasOwn(last ?? {}, "constructor")).toBe(true);
    expect(Object.hasOwn(last ?? {}, "toString")).toBe(true);
    expect(screen.getByRole("textbox", { name: "constructor" })).not.toHaveAttribute("placeholder");
    expect(screen.getByRole("textbox", { name: "toString" })).not.toHaveAttribute("placeholder");
  });
});
