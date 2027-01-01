import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";

function editProvider(module: string, config: object, inherited = {}, extra = {}) {
  const stored = { id: "lists", name: "Lists", module, config, ...extra };
  const effective = { ...stored, config: { ...inherited, ...config } };
  const api = mockApi([
    { path: "/feed-providers", body: { items: [effective] } },
    { path: "/feed-providers/lists/resolved", body: { stored, effective } },
    { path: "/secrets", body: { items: [{ name: "key" }, { name: "new-key" }] } },
    { path: "/proxies", body: { items: [{ id: "gateway", name: "Gateway" }, { id: "edge", name: "Edge only", reachable_from: { core: false } }] } },
    { path: "/trust-stores", body: { items: [{ id: "roots", name: "Private roots" }] } },
    {
      method: "PUT", path: "/feed-providers/lists",
      body: ({ body }: Call) => JSON.stringify(body).includes("http://")
        ? reply(422, { error: { code: "validation", message: "URL must use HTTPS" } })
        : body,
    },
  ]);
  window.history.replaceState(null, "", "/feed-providers/lists/settings");
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
  return { stored, puts: () => api.calls.filter((c) => c.method === "PUT").map((c) => c.body) };
}

async function choose(label: string, name: string) {
  fireEvent.click(await screen.findByRole("combobox", { name: label }));
  const option = await screen.findByRole("option", { name });
  fireEvent.pointerDown(option);
  fireEvent.mouseUp(option);
  fireEvent.click(option);
}

async function change(label: string, value: string) {
  fireEvent.change(await screen.findByLabelText(label), { target: { value } });
}

function save() {
  fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
}

it("keeps archive settings, selection and credentials across a refused then corrected HTTP edit", async () => {
  const config = {
    url: "https://lists.example/old", archive: "tar", archive_limits: { members: 10 },
    headers: { Authorization: "Bearer ${secret:key}", Accept: "text/plain" },
  };
  const { stored, puts } = editProvider("http", config, {}, {
    files: [{ match: "*.txt", feed: { format: "adblock" } }], exclude: ["skip.txt"],
  });
  await change("Download URL", "http://lists.example/new");
  expect(document.body.innerHTML).not.toContain("${secret:");
  await change("Header 2 value", "application/x-tar");
  await choose("Proxy", "Gateway");
  await choose("Trust store", "Private roots");
  save();
  expect(await screen.findByText("URL must use HTTPS")).toBeVisible();
  await change("Download URL", "https://lists.example/new");
  save();
  await waitFor(() => expect(puts()[1]).toEqual({
    ...stored, proxy: "gateway", trust_store: "roots",
    config: { ...config, url: "https://lists.example/new", headers: { ...config.headers, Accept: "application/x-tar" } },
  }));
});

it("updates a GitHub preset without pinning the inherited owner or exposing the token", async () => {
  const config = { token: "${secret:key}" };
  const { stored, puts } = editProvider("github", config, { owner: "org", repo: "old", branch: "stable" }, { preset: { id: "lists" } });
  await change("Repository name", "new");
  await change("Branch (optional)", "");
  expect(document.body.innerHTML).not.toContain("${secret:");
  save();
  await waitFor(() => expect(puts()).toEqual([{ ...stored, config: { ...config, repo: "new", branch: null } }]));
});

it("updates a GitLab preset without pinning the inherited project or exposing the token", async () => {
  const config = { token: "${secret:key}" };
  const inherited = { base_url: "https://gitlab.com", project: "group/lists", folder: "dns", branch: "stable" };
  const { stored, puts } = editProvider("gitlab", config, inherited, { preset: { id: "lists" } });
  expect(await screen.findByLabelText("Project path")).toHaveValue("group/lists");
  expect(screen.getByText(/scopes read_api and read_repository/)).toBeVisible();
  await change("Folder (optional)", "");
  await change("Branch (optional)", "next");
  await choose("Credential secret (optional)", "new-key");
  expect(document.body.innerHTML).not.toContain("${secret:");
  save();
  await waitFor(() => expect(puts()).toEqual([
    { ...stored, config: { token: "${secret:new-key}", folder: null, branch: "next" } },
  ]));
});

it("requires a GitLab project, warns before the token goes to another server, and reads no server as gitlab.com", async () => {
  const config = { base_url: "https://gitlab.example", project: "group/lists", token: "${secret:key}" };
  const { stored, puts } = editProvider("gitlab", config);
  await change("Project path", " ");
  expect(screen.queryByText(/The new URL will receive the selected credentials/)).toBeNull();
  save();
  expect(await screen.findAllByText("Enter a project path.")).not.toHaveLength(0);
  expect(puts()).toHaveLength(0);
  await change("Project path", "group/sub/lists");
  await change("GitLab server", "");
  expect(screen.getByText(/The new URL will receive the selected credentials/)).toBeVisible();
  save();
  await waitFor(() => expect(puts()).toEqual([
    { ...stored, config: { ...config, base_url: "https://gitlab.com", project: "group/sub/lists" } },
  ]));
});

it("edits MISP authorization and custom headers without changing filters or allowing duplicate names", async () => {
  const config = {
    url: "https://misp.example", types: ["domain"], published_only: true,
    headers: { authorization: "${secret:key}" },
  };
  const { stored, puts } = editProvider("misp", config, {}, { proxy: "gateway", trust_store: "roots" });
  await choose("Credential secret (optional)", "new-key");
  await choose("Proxy", "Direct HTTPS");
  await choose("Trust store", "Mozilla roots (default)");
  fireEvent.click(screen.getByRole("button", { name: "Add header" }));
  await change("Header 2 name", "Authorization");
  save();
  expect(await screen.findByText("Use each header name only once.")).toBeVisible();
  expect(puts()).toHaveLength(0);
  await change("Header 2 name", "X-Key");
  await choose("Header 2 secret", "key");
  save();
  await waitFor(() => expect(puts()).toEqual([{
    ...stored, proxy: null, trust_store: null,
    config: { ...config, headers: { authorization: "${secret:new-key}", "X-Key": "${secret:key}" } },
  }]));
});

it.each([
  ["emerging_threats", "Mirror base URL (optional)", "base_url"],
  ["alphamountain_threat_1000", "CSV URL (optional)", "url"],
])("edits the %s mirror without offering unsupported credentials", async (module, label, key) => {
  const { stored, puts } = editProvider(module, {});
  await change(label, "https://mirror.example/data");
  expect(screen.queryByRole("combobox", { name: "Credential secret (optional)" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Add header" })).toBeNull();
  save();
  await waitFor(() => expect(puts()).toEqual([{ ...stored, config: { [key]: "https://mirror.example/data" } }]));
});

it("removes an HTTP credential and a custom header only on explicit save", async () => {
  const config = {
    url: "https://lists.example/old",
    headers: { Authorization: "Bearer ${secret:key}", "X-Key": "${secret:new-key}" },
  };
  const { stored, puts } = editProvider("http", config);
  await choose("Credential secret (optional)", "None");
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(puts()).toHaveLength(0);
  expect(screen.getByRole("combobox", { name: "Credential secret (optional)" })).toHaveTextContent("key");
  fireEvent.click(screen.getByRole("button", { name: "Remove header" }));
  await choose("Credential secret (optional)", "None");
  save();
  await waitFor(() => expect(puts()).toEqual([{ ...stored, config: { url: config.url, headers: {} } }]));
});

it("retains authentication schemes when clearing and reselecting secrets before saving", async () => {
  const config = {
    url: "https://lists.example/old",
    headers: { authorization: "Bearer ${secret:key}", "X-Auth": "Basic ${secret:key}" },
  };
  const { stored, puts } = editProvider("http", config);
  await choose("Credential secret (optional)", "None");
  await choose("Credential secret (optional)", "key");
  expect(screen.queryByRole("button", { name: "Apply Changes" })).toBeNull();
  await change("Header 2 name", "X-Other");
  await choose("Header 2 secret", "Choose a secret");
  await choose("Header 2 secret", "new-key");
  save();
  await waitFor(() => expect(puts()).toEqual([{
    ...stored,
    config: { ...config, headers: { authorization: config.headers.authorization, "X-Other": "Basic ${secret:new-key}" } },
  }]));
});

it("keeps the active header input when removing a preceding row", async () => {
  editProvider("http", { url: "https://lists.example/", headers: { Accept: "text/plain" } });
  fireEvent.click(await screen.findByRole("button", { name: "Add header" }));
  const input = screen.getByLabelText("Header 2 name");
  input.focus();
  await change("Header 2 name", "X-Key");
  fireEvent.click(screen.getAllByRole("button", { name: "Remove header" })[0]!);
  expect(screen.getByLabelText("Header 1 name")).toHaveFocus();
  expect(screen.getByLabelText("Header 1 name")).toHaveValue("X-Key");
});
