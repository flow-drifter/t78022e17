import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { FeedProviderDef, ProxyDef, SecretView, SqsQueueDef, TrustStoreDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { createdId } from "@/test/generated-id";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import { makeProviderStatus, makeSecret } from "./provider-test-helpers";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

async function selectIn(container: HTMLElement, comboboxName: string, optionName: string | RegExp) {
  const trigger = within(container).getByRole("combobox", { name: comboboxName });
  fireEvent.click(trigger);
  const opt = await screen.findByRole("option", { name: optionName });
  fireEvent.pointerDown(opt);
  fireEvent.mouseUp(opt);
  fireEvent.click(opt);
  return trigger;
}

const VALID_TEST_PEM =
  "-----BEGIN CERTIFICATE-----\n" +
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtestcertificatebody\n" +
  "-----END CERTIFICATE-----";

describe("nested SQS queue, secret, header secret, proxy, and trust store creation in provider editors (#1269, Checklist B)", () => {
  it("creates nested SQS queue (with nested secret and Core proxy), header secret, proxy, and trust store from New provider without losing parent draft", async () => {
    const providers: FeedProviderDef[] = [];
    const queues: SqsQueueDef[] = [];
    const secrets: SecretView[] = [];
    const proxies: ProxyDef[] = [];
    const stores: TrustStoreDef[] = [];
    let releaseQueuePost!: (val: unknown) => void;
    let queuePostCount = 0;

    const api = mockApi([
      { method: "GET", path: "/feed-providers", body: () => ({ items: providers }) },
      { method: "GET", path: "/feed-provider-status", body: { items: [] } },
      { method: "GET", path: "/sqs-queues", body: () => ({ items: queues }) },
      { method: "GET", path: "/sqs-queue-status", body: { items: [] } },
      { method: "GET", path: "/secrets", body: () => ({ items: secrets }) },
      { method: "GET", path: "/proxies", body: () => ({ items: proxies }) },
      { method: "GET", path: "/trust-stores", body: () => ({ items: stores }) },
      { method: "GET", path: "/feeds", body: { items: [] } },
      { method: "GET", path: "/bundles", body: { items: [] } },
      {
        method: "PUT",
        path: /^\/secrets\/([^/]+)$/,
        body: (c: Call) => {
          const name = decodeURIComponent(c.path.slice("/secrets/".length));
          const body = c.body as { display_name?: string | null };
          const next = makeSecret({ name, display_name: body.display_name || name });
          secrets.push(next);
          return next;
        },
      },
      {
        method: "POST",
        path: "/proxies",
        body: (c: Call) => {
          const p = c.body as ProxyDef;
          proxies.push(p);
          return { entity: p, warnings: [] };
        },
      },
      {
        method: "POST",
        path: "/trust-stores",
        body: (c: Call) => {
          const st = c.body as TrustStoreDef;
          stores.push(st);
          return { entity: st, warnings: [] };
        },
      },
      {
        method: "POST",
        path: "/sqs-queues",
        body: (c: Call) => {
          queuePostCount += 1;
          const q = c.body as SqsQueueDef;
          return new Promise((resolve) => {
            releaseQueuePost = (val) => {
              queues.push(q);
              resolve(val ?? { entity: q, warnings: [] });
            };
          });
        },
      },
      {
        method: "POST",
        path: "/feed-providers",
        body: (c: Call) => {
          const p = c.body as FeedProviderDef;
          providers.push(p);
          return p;
        },
      },
    ]);

    renderLive("/feed-providers");
    fireEvent.click(await screen.findByRole("link", { name: "New provider" }));
    const parentDialog = await screen.findByRole("dialog", { name: "New feed provider" });

    fireEvent.change(within(parentDialog).getByLabelText("Name"), { target: { value: "Nested HTTP Source" } });
    fireEvent.change(within(parentDialog).getByLabelText("Download URL"), {
      target: { value: "https://lists.example/nested.txt" },
    });

    // 1. Nested Authorization secret creation + focus return.
    const authTrigger = await selectIn(parentDialog, "Credential secret (optional)", "+ Create secret");
    const authSecretDialog = await screen.findByRole("dialog", { name: "New secret" });
    fireEvent.change(within(authSecretDialog).getByLabelText("Display name (optional)"), { target: { value: "Feed Auth" } });
    fireEvent.change(within(authSecretDialog).getByLabelText("Secret value"), { target: { value: "tok-1" } });
    fireEvent.click(within(authSecretDialog).getByRole("button", { name: "Create secret" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New secret" })).toBeNull());
    await waitFor(() => expect(authTrigger).toHaveFocus());

    // 2. Nested custom header secret creation.
    fireEvent.click(within(parentDialog).getByRole("button", { name: "Add header" }));
    fireEvent.change(within(parentDialog).getByLabelText("Header 2 name"), { target: { value: "X-Api-Key" } });
    await selectIn(parentDialog, "Header 2 secret", "+ Create secret");
    const hdrSecretDialog = await screen.findByRole("dialog", { name: "New secret" });
    fireEvent.change(within(hdrSecretDialog).getByLabelText("Display name (optional)"), { target: { value: "Header Key" } });
    fireEvent.change(within(hdrSecretDialog).getByLabelText("Secret value"), { target: { value: "hdr-1" } });
    fireEvent.click(within(hdrSecretDialog).getByRole("button", { name: "Create secret" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New secret" })).toBeNull());

    // 3. Nested Trust store creation.
    await selectIn(parentDialog, "Trust store", "+ Create trust store");
    const storeDialog = await screen.findByRole("dialog", { name: "New trust store" });
    fireEvent.change(within(storeDialog).getByLabelText("Name"), { target: { value: "Private CA" } });
    fireEvent.change(within(storeDialog).getByLabelText("Additional CA certificates (PEM) (optional)"), {
      target: { value: VALID_TEST_PEM },
    });
    fireEvent.click(within(storeDialog).getByRole("button", { name: "Create trust store" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New trust store" })).toBeNull());

    // 4. Switch schedule to SQS with an empty queue list -> create nested SQS queue with nested secret + Core proxy.
    await selectIn(parentDialog, "Check schedule", /When a queue says so/);
    const queueTrigger = await selectIn(parentDialog, "SQS queue", "+ Create SQS queue");
    const queueDialog = await screen.findByRole("dialog", { name: "New SQS queue" });
    fireEvent.change(within(queueDialog).getByLabelText("Name"), { target: { value: "Partner Events" } });
    fireEvent.change(within(queueDialog).getByLabelText("Queue URL"), {
      target: { value: "https://sqs.eu-west-1.amazonaws.com/123456789012/partner-events" },
    });
    fireEvent.change(within(queueDialog).getByLabelText("Access key ID"), { target: { value: "AKIAIOSFODNN7EXAMPLE" } });

    // Nested secret inside nested SQS queue dialog.
    await selectIn(queueDialog, "Secret access key", "+ Create secret");
    const sqsSecretDialog = await screen.findByRole("dialog", { name: "New secret" });
    fireEvent.change(within(sqsSecretDialog).getByLabelText("Display name (optional)"), { target: { value: "SQS Key" } });
    fireEvent.change(within(sqsSecretDialog).getByLabelText("Secret value"), { target: { value: "sqs-secret-val" } });
    fireEvent.click(within(sqsSecretDialog).getByRole("button", { name: "Create secret" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New secret" })).toBeNull());

    // Nested Core-reachable proxy inside nested SQS queue dialog.
    await selectIn(queueDialog, "Proxy", "+ Create proxy");
    const sqsProxyDialog = await screen.findByRole("dialog", { name: "New proxy" });
    fireEvent.change(within(sqsProxyDialog).getByLabelText("Name"), { target: { value: "Core Egress" } });
    fireEvent.change(within(sqsProxyDialog).getByLabelText("IP address and port"), { target: { value: "192.0.2.10:3128" } });
    fireEvent.click(within(sqsProxyDialog).getByRole("button", { name: "Create proxy" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New proxy" })).toBeNull());

    // Queue draft stayed intact through both nested creations; double-submit only sends one POST.
    expect(within(queueDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Partner Events");
    const createQueueBtn = within(queueDialog).getByRole("button", { name: "Create SQS queue" });
    fireEvent.click(createQueueBtn);
    fireEvent.click(createQueueBtn);
    await waitFor(() => expect(queuePostCount).toBe(1));
    releaseQueuePost(undefined);

    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New SQS queue" })).toBeNull());
    expect(queuePostCount).toBe(1);
    await waitFor(() => expect(queueTrigger).toHaveFocus());

    // Parent provider draft stayed intact and did NOT auto-submit!
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/feed-providers")).toHaveLength(0);
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Nested HTTP Source");
    expect(within(parentDialog).getByLabelText<HTMLInputElement>("Download URL").value).toBe(
      "https://lists.example/nested.txt",
    );
    expect(queueTrigger).toHaveTextContent("Partner Events");

    // Also choose newly created Core proxy on the provider and explicitly submit parent.
    await selectIn(parentDialog, "Proxy", "Core Egress");
    fireEvent.click(within(parentDialog).getByRole("button", { name: "Create provider" }));

    await waitFor(() => expect(providers).toHaveLength(1));
    expect(providers[0]).toMatchObject({
      name: "Nested HTTP Source",
      proxy: createdId(api.calls, "/proxies"),
      trust_store: createdId(api.calls, "/trust-stores"),
      trigger: { kind: "sqs", queue: createdId(api.calls, "/sqs-queues") },
      config: {
        url: "https://lists.example/nested.txt",
        headers: {
          Authorization: "${secret:feed-auth}",
          "X-Api-Key": "${secret:header-key}",
        },
      },
    });
  });

  it("preserves existing provider Settings drafts through nested SQS queue error, retry, cancel, late save, and reload", async () => {
    let savedProvider: FeedProviderDef = {
      id: "existing-p",
      name: "Existing Source",
      module: "http",
      enabled: true,
      config: { url: "https://lists.example/v1.txt" },
      trigger: { kind: "dynamic", min_interval: "15m" },
    };
    const queues: SqsQueueDef[] = [];
    const secrets: SecretView[] = [makeSecret({ name: "sqs-key", display_name: "SQS Key" })];
    let queueMode: "fail" | "slow" | "ok" = "fail";
    let resolveSlowQueue!: (val: unknown) => void;

    const api = mockApi([
      { method: "GET", path: "/feed-providers", body: () => ({ items: [savedProvider] }) },
      { method: "GET", path: "/feed-provider-status", body: () => ({ items: [makeProviderStatus({ provider: "existing-p", name: "Existing Source", module: "http" })] }) },
      { method: "GET", path: "/feed-providers/existing-p/status", body: () => makeProviderStatus({ provider: "existing-p", name: "Existing Source", module: "http" }) },
      { method: "GET", path: "/feed-providers/existing-p/resolved", body: () => ({ stored: savedProvider, effective: savedProvider, inherited: {}, provenance: {}, chain: [], revision: "r1" }) },
      {
        method: "PUT",
        path: "/feed-providers/existing-p",
        body: (c: Call) => {
          savedProvider = c.body as FeedProviderDef;
          return savedProvider;
        },
      },
      { method: "GET", path: "/sqs-queues", body: () => ({ items: queues }) },
      { method: "GET", path: "/sqs-queue-status", body: { items: [] } },
      { method: "GET", path: "/secrets", body: () => ({ items: secrets }) },
      { method: "GET", path: "/proxies", body: { items: [] } },
      { method: "GET", path: "/trust-stores", body: { items: [] } },
      { method: "GET", path: "/feeds", body: { items: [] } },
      { method: "GET", path: "/bundles", body: { items: [] } },
      {
        method: "POST",
        path: "/sqs-queues",
        body: (c: Call) => {
          const q = c.body as SqsQueueDef;
          if (queueMode === "fail") {
            return reply(500, { error: { code: "internal", message: "SQS backend error" } });
          }
          if (queueMode === "slow") {
            return new Promise((resolve) => {
              resolveSlowQueue = () => {
                queues.push(q);
                resolve({ entity: q, warnings: [] });
              };
            });
          }
          queues.push(q);
          return { entity: q, warnings: [] };
        },
      },
    ]);

    const { unmount } = renderLive("/feed-providers/existing-p/settings");

    // Make parent draft dirty.
    const urlInput = await screen.findByLabelText<HTMLInputElement>("Download URL");
    fireEvent.change(urlInput, { target: { value: "https://lists.example/v2.txt" } });
    await selectIn(document.body, "Check schedule", /When a queue says so/);

    // 1. Open nested SQS queue -> dirty Escape prompts before discarding, Keep editing retains draft, Discard closes child cleanly.
    const queueTrigger = await selectIn(document.body, "SQS queue", "+ Create SQS queue");
    let qDialog = await screen.findByRole("dialog", { name: "New SQS queue" });
    fireEvent.change(within(qDialog).getByLabelText("Name"), { target: { value: "Unsaved Queue" } });
    fireEvent.keyDown(qDialog, { key: "Escape" });
    const discardPrompt = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(discardPrompt).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog", { name: "Discard unsaved changes?" })).toBeNull());
    expect(within(qDialog).getByLabelText<HTMLInputElement>("Name").value).toBe("Unsaved Queue");
    fireEvent.keyDown(qDialog, { key: "Escape" });
    const discardPrompt2 = await screen.findByRole("alertdialog", { name: "Discard unsaved changes?" });
    fireEvent.click(within(discardPrompt2).getByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New SQS queue" })).toBeNull());
    await waitFor(() => expect(queueTrigger).toHaveFocus());
    expect(urlInput.value).toBe("https://lists.example/v2.txt");

    // 2. Open nested SQS queue -> failed save keeps dialog open and preserves draft, then retry + cancel before slow save resolves.
    await selectIn(document.body, "SQS queue", "+ Create SQS queue");
    qDialog = await screen.findByRole("dialog", { name: "New SQS queue" });
    fireEvent.change(within(qDialog).getByLabelText("Name"), { target: { value: "Late Queue" } });
    fireEvent.change(within(qDialog).getByLabelText("Queue URL"), {
      target: { value: "https://sqs.eu-west-1.amazonaws.com/123456789012/late-q" },
    });
    fireEvent.change(within(qDialog).getByLabelText("Access key ID"), { target: { value: "AKIAIOSFODNN7EXAMPLE" } });
    await selectIn(qDialog, "Secret access key", "SQS Key");
    fireEvent.click(within(qDialog).getByRole("button", { name: "Create SQS queue" }));
    expect(await within(qDialog).findByText("SQS backend error")).toBeInTheDocument();

    // 2. Retry with slow response, cancel BEFORE it resolves -> late save MUST NOT select the queue on parent.
    queueMode = "slow";
    fireEvent.click(within(qDialog).getByRole("button", { name: "Create SQS queue" }));
    fireEvent.click(within(qDialog).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New SQS queue" })).toBeNull());
    resolveSlowQueue(undefined);
    await waitFor(() => expect(queues).toHaveLength(1));
    expect(queueTrigger).not.toHaveTextContent("Late Queue");
    expect(urlInput.value).toBe("https://lists.example/v2.txt");

    // 3. Open nested SQS queue again -> create real queue -> selected in parent without saving parent yet.
    queueMode = "ok";
    await selectIn(document.body, "SQS queue", "+ Create SQS queue");
    qDialog = await screen.findByRole("dialog", { name: "New SQS queue" });
    fireEvent.change(within(qDialog).getByLabelText("Name"), { target: { value: "Active Queue" } });
    fireEvent.change(within(qDialog).getByLabelText("Queue URL"), {
      target: { value: "https://sqs.eu-west-1.amazonaws.com/123456789012/active-q" },
    });
    fireEvent.change(within(qDialog).getByLabelText("Access key ID"), { target: { value: "AKIAIOSFODNN7EXAMPLE" } });
    await selectIn(qDialog, "Secret access key", "SQS Key");
    fireEvent.click(within(qDialog).getByRole("button", { name: "Create SQS queue" }));

    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New SQS queue" })).toBeNull());
    await waitFor(() => expect(queueTrigger).toHaveFocus());
    expect(queueTrigger).toHaveTextContent("Active Queue");
    expect(api.calls.filter((c) => c.method === "PUT")).toHaveLength(0);

    // 4. Explicitly apply parent changes and verify persisted selection after reload.
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Provider saved")).toBeInTheDocument();
    expect(savedProvider.trigger).toMatchObject({ kind: "sqs", queue: queues.find((q) => q.name === "Active Queue")?.id });
    expect((savedProvider.config as Record<string, unknown>).url).toBe("https://lists.example/v2.txt");

    unmount();
    renderLive("/feed-providers/existing-p/settings");
    expect(await screen.findByRole("combobox", { name: "SQS queue" })).toHaveTextContent("Active Queue");
  });
});
