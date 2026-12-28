import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { placeIdPopup, ShortId } from "@/components/purchase/display";

const ID = "8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24";

function setViewportWidth(width: number) {
  Object.defineProperty(document.documentElement, "clientWidth", {
    configurable: true,
    value: width,
  });
}

function buttonAt(left: number): HTMLButtonElement {
  const button = document.createElement("button");
  vi.spyOn(button, "getBoundingClientRect").mockReturnValue(
    DOMRect.fromRect({ x: left, y: 0, width: 50, height: 28 }),
  );
  return button;
}

afterEach(() => {
  setViewportWidth(0);
  vi.restoreAllMocks();
});

describe("placeIdPopup (WCAG 1.4.10)", () => {
  it("caps the popup at the viewport less a gap on each side at 320 px", () => {
    setViewportWidth(320);
    const button = buttonAt(16);
    placeIdPopup(button);
    expect(button.style.getPropertyValue("--id-popup-max-width")).toBe("304px");
    expect(button.style.getPropertyValue("--id-popup-shift")).toBe("-8px");
  });

  it("shifts the popup left so its right edge stays inside the viewport", () => {
    setViewportWidth(320);
    const button = buttonAt(250);
    placeIdPopup(button);
    const shift = parseFloat(button.style.getPropertyValue("--id-popup-shift"));
    const width = parseFloat(button.style.getPropertyValue("--id-popup-max-width"));
    expect(250 + shift).toBeGreaterThanOrEqual(8);
    expect(250 + shift + width).toBeLessThanOrEqual(312);
  });

  it("does not move a popup that already fits", () => {
    setViewportWidth(1280);
    const button = buttonAt(100);
    placeIdPopup(button);
    expect(button.style.getPropertyValue("--id-popup-max-width")).toBe("384px");
    expect(button.style.getPropertyValue("--id-popup-shift")).toBe("0px");
  });
});

describe("ShortId copy button popup (WCAG 1.4.13)", () => {
  it("hides the full-ID popup on Escape without moving focus, and shows it again on refocus", async () => {
    const user = userEvent.setup();
    render(
      <>
        <button type="button">Before</button>
        <ShortId value={ID} label="agent ID" />
      </>,
    );
    const copy = screen.getByRole("button", { name: `Copy agent ID ${ID}` });
    await user.tab();
    await user.tab();
    expect(copy).toHaveFocus();
    expect(copy).toHaveAttribute("data-full", ID);
    expect(copy).not.toHaveAttribute("data-popup");

    await user.keyboard("{Escape}");
    expect(copy).toHaveAttribute("data-popup", "dismissed");
    expect(copy).toHaveFocus();

    await user.tab({ shift: true });
    await user.tab();
    expect(copy).not.toHaveAttribute("data-popup");
  });

  it("lets Escape dismiss a popup shown by hover while focus is elsewhere", () => {
    render(
      <>
        <button type="button">Elsewhere</button>
        <ShortId value={ID} label="agent ID" />
      </>,
    );
    const elsewhere = screen.getByRole("button", { name: "Elsewhere" });
    elsewhere.focus();
    const copy = screen.getByRole("button", { name: `Copy agent ID ${ID}` });
    fireEvent.mouseEnter(copy);
    fireEvent.keyDown(elsewhere, { key: "Escape" });
    expect(copy).toHaveAttribute("data-popup", "dismissed");
    expect(elsewhere).toHaveFocus();
    fireEvent.mouseLeave(copy);
    fireEvent.mouseEnter(copy);
    expect(copy).not.toHaveAttribute("data-popup");
  });
});
