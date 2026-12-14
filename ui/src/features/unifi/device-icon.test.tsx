import { expect, it } from "vitest";
import { fireEvent, render } from "@testing-library/react";
import { DeviceIcon } from "./device-icon";

it("uses only local content IDs, falls back on errors and retries a new icon", () => {
  const id = "b".repeat(64);
  const { container, rerender } = render(<DeviceIcon kind="wired" />);
  for (const value of ["https://example.test/icon", "//example.test/icon", "../" + id, id + "?client=phone", id + "/a", "a".repeat(63)]) {
    rerender(<DeviceIcon kind="wired" id={value} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("svg")).toBeVisible();
  }
  rerender(<DeviceIcon kind="wired" id={id} />);
  const image = container.querySelector("img")!;
  expect(image).toHaveAttribute("src", "/api/ui/v1/unifi/icons/" + id);
  expect(image).toHaveAttribute("referrerpolicy", "no-referrer");
  fireEvent.error(image);
  expect(container.querySelector("img")).toBeNull();
  expect(container.querySelector("svg")).toBeVisible();
  rerender(<DeviceIcon kind="wired" id={"a".repeat(64)} />);
  expect(container.querySelector("img")).toBeVisible();
});
