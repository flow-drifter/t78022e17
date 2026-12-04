import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { applyTheme, ThemeProvider, useTheme } from "./theme";

function Probe() {
  const { choice, resolved } = useTheme();
  return <span data-testid="theme">{`${choice}:${resolved}`}</span>;
}

describe("theme matchMedia fallback", () => {
  it("falls back to light without throwing when window.matchMedia is missing", () => {
    const desc = Object.getOwnPropertyDescriptor(window, "matchMedia");
    Object.defineProperty(window, "matchMedia", {
      configurable: true,
      writable: true,
      value: undefined,
    });
    try {
      expect(applyTheme("system")).toBe("light");
      expect(document.documentElement.classList.contains("dark")).toBe(false);
      render(
        <ThemeProvider>
          <Probe />
        </ThemeProvider>,
      );
      expect(screen.getByTestId("theme").textContent).toBe("system:light");
    } finally {
      if (desc) {
        Object.defineProperty(window, "matchMedia", desc);
      } else {
        Reflect.deleteProperty(window, "matchMedia");
      }
    }
  });
});
