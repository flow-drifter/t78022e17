import { expect, it } from "vitest";
import { screen, within, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { T, entityStore, page } from "@/test/helpers";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const URL = "https://sqs.eu-west-1.amazonaws.com/123456789012/lists";
const STATUS = {
  queue: "lists", name: "Lists", subscribers: ["malware"], polled: true, alert: false,
  received: 12, matched: 9, unmatched: 3, unreadable: 1, last_unreadable: "the body isn't JSON",
  last_receive_at: null, last_message_at: null, last_error: null, last_error_at: null,
  receive_failing_since: null, delete_failing_since: null,
};

it("lists each queue with its state and subscribers, and keeps Delete off while a provider subscribes", async () => {
  const queues = entityStore("sqs-queues", [{ id: "lists", name: "Lists", queue_url: URL, access_key_id: "AKIAIOSFODNN7EXAMPLE", secret_access_key: "${secret:aws_key}" }]);
  mockApi([
    ...queues.routes,
    { method: "GET", path: "/feed-providers", body: page([{ id: "malware", name: "Malware lists", module: "http", enabled: true, config: {}, files: [], exclude: [], trigger: { kind: "sqs", queue: "lists" } }]) },
    { method: "GET", path: "/sqs-queues/lists/status", body: STATUS },
  ]);
  renderApp("/sqs-queues");
  const table = within(await screen.findByRole("table", { name: "SQS queues" }));
  expect(await table.findByText(/12 received · 9 matched · 3 unmatched · 1 unreadable/)).toBeVisible();
  expect(table.getByRole("link", { name: "Malware lists" })).toHaveAttribute("href", "/feed-providers/malware");
  expect(table.getByText(URL)).toBeVisible();
  expect(table.getByRole("button", { name: "Delete" })).toBeDisabled();
});

it("creates a queue with its URL, typed key id and stored secret key", async () => {
  const user = userEvent.setup();
  const queues = entityStore("sqs-queues", []);
  const secret = { name: "aws_key", has_value: true, writable: true, revision: "1", updated_at: null, reference: "${secret:aws_key}", edges: [] };
  mockApi([...queues.routes, { method: "GET", path: "/secrets", body: page([secret]), pure: true }]);
  renderApp("/sqs-queues");
  await user.click(await screen.findByRole("button", { name: "New queue" }));
  const dialog = within(screen.getByRole("dialog", { name: "New SQS queue" }));
  await user.type(dialog.getByLabelText(/^Name/), "Lists");
  await user.type(dialog.getByRole("textbox", { name: /^Queue URL/ }), URL);
  await user.type(dialog.getByRole("textbox", { name: /^Access key id/ }), "AKIAIOSFODNN7EXAMPLE");
  expect(dialog.getByRole("button", { name: "Create queue" })).toBeDisabled();
  await user.click(dialog.getByRole("button", { name: "Choose a secret for Secret access key" }));
  const chooser = within(await screen.findByRole("dialog", { name: "Choose a secret" }));
  await user.click(await chooser.findByRole("button", { name: /^aws_key/ }, T));
  await user.click(dialog.getByRole("button", { name: "Create queue" }));
  await waitFor(() => expect(queues.list()).toHaveLength(1));
  expect(queues.list()[0]).toEqual({ id: "lists", name: "Lists", queue_url: URL, access_key_id: "AKIAIOSFODNN7EXAMPLE", secret_access_key: "${secret:aws_key}" });
  await waitFor(() => expect(screen.queryByRole("dialog", { name: "New SQS queue" })).toBeNull());
});
