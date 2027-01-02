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

it("draws a UniFi device without a picture by its type, not its model code", () => {
  const drawing = (device: Parameters<typeof DeviceArt>[0]["device"]) => {
    const { container } = render(<DeviceArt device={device} />);
    const svg = container.querySelector("svg.device-art")!;
    // The gradients' ids differ in each drawing.
    return svg.innerHTML.replace(/(id="|url\(#)[^")]*?(metal|front|glass)/g, "$1$2");
  };
  const accessPoint = drawing({ name: "", model: "Access point" });
  const networkSwitch = drawing({ name: "", model: "Switch" });
  const gateway = drawing({ name: "", is_gateway: true });
  expect(new Set([accessPoint, networkSwitch, gateway]).size).toBe(3);

  expect(drawing({ name: "Rack", model: "USL8LP", type: "usw" })).toBe(networkSwitch);
  expect(drawing({ name: "Hall", model: "U7PRO", type: "uap" })).toBe(accessPoint);
  expect(drawing({ name: "Attic", model: "UX", type: "udm" })).toBe(accessPoint);
  expect(drawing({ name: "Main", model: "UX", type: "udm", is_gateway: true })).toBe(gateway);
});
