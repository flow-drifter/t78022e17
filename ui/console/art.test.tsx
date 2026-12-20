import "@testing-library/jest-dom/vitest";
import { afterEach, expect, it } from "vitest";
import { cleanup, fireEvent, render } from "@testing-library/react";
import { DeviceArt } from "./art";

afterEach(cleanup);

it("shows only Core-cached thumbnails, keeps the generic art otherwise and retries a new hash", () => {
  const device = { name: "Studio laptop" };
  const hash = "b".repeat(64);
  const { container, rerender } = render(<DeviceArt device={device} />);
  expect(container.querySelector("img")).toBeNull();
  expect(container.querySelector("svg.device-art")).toBeInTheDocument();

  for (const value of [
    "",
    null,
    "https://controller.example/icon.png",
    "//controller.example/icon.png",
    "../" + hash,
    hash + "?size=64",
    hash + "/x",
    "B".repeat(64),
    "a".repeat(63),
  ]) {
    rerender(<DeviceArt device={device} thumbnail={value} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("svg.device-art")).toBeInTheDocument();
  }

  rerender(<DeviceArt device={device} thumbnail={hash} size={20} />);
  const image = container.querySelector("img")!;
  expect(image).toHaveAttribute("src", "/api/ui/v1/unifi/icons/" + hash);
  expect(image).toHaveAttribute("referrerpolicy", "no-referrer");
  expect(image).toHaveAttribute("width", "20");
  expect(image).toHaveClass("device-art");
  expect(container.querySelector("svg")).toBeNull();

  fireEvent.error(image);
  expect(container.querySelector("img")).toBeNull();
  expect(container.querySelector("svg.device-art")).toBeInTheDocument();

  rerender(<DeviceArt device={device} thumbnail={"a".repeat(64)} />);
  expect(container.querySelector("img")).toHaveAttribute("src", "/api/ui/v1/unifi/icons/" + "a".repeat(64));
});
