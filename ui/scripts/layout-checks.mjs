// What the browser tests measure on a page: its layout, and the cursor of its controls.

/** Visible enabled interactive controls that do not show a pointer cursor. */
export function controlsWithoutPointer(page, scope = "body") {
  return page.evaluate((sel) => {
    const clickable =
      'a[href], button, summary, select, input:is([type="checkbox"], [type="radio"], [type="file"], [type="button"], [type="submit"], [type="reset"]), ' +
      '[role="button"], [role="tab"], [role="radio"], [role="checkbox"], [role="switch"], [role="option"], [role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"]';
    const isDisabled = (el) =>
      el.matches(':disabled, [aria-disabled="true"], [data-disabled], [aria-hidden="true"]') ||
      el.closest('[inert], [aria-hidden="true"]');
    return [...document.querySelector(sel).querySelectorAll(clickable)]
      .filter((el) => !isDisabled(el) && el.checkVisibility({ checkOpacity: true }) && getComputedStyle(el).pointerEvents !== "none")
      .filter((el) => getComputedStyle(el).cursor !== "pointer")
      .map((el) => `<${el.localName}> ${(el.getAttribute("aria-label") ?? el.textContent).trim().slice(0, 40)}`);
  }, scope);
}

/**
 * Checks container bounds, clipped controls outside independent horizontal scroll boxes, and
 * table-cell/inspector text and control containment (catching overflows hidden by `.console { overflow: hidden }`
 * or `td { overflow: hidden }`).
 */
export async function layoutBoundsViolations(page, { checkTableHorizontalFit = false } = {}) {
  // Wait two animation frames so ResizeObserver-driven responsive column folding settles before measuring.
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  return page.evaluate(boundsIssues, checkTableHorizontalFit);
}

/** Runs in the page, so everything that it uses is inside. */
function boundsIssues(enforceTableFit) {
  const vw = window.innerWidth;
  const labelOf = (el) => (el.getAttribute("aria-label") ?? el.textContent ?? "").trim().slice(0, 40);
  const innerBounds = (el) => {
    const box = el.getBoundingClientRect();
    const css = getComputedStyle(el);
    const px = (name) => Number.parseFloat(css[name]);
    return [box.left + px("paddingLeft") + px("borderLeftWidth"), box.right - px("paddingRight") - px("borderRightWidth")];
  };
  const outside = (rect, [left, right]) => rect.width > 1 && (rect.left < left - 0.5 || rect.right > right + 0.5);
  const textOverflows = (el, bounds) => {
    const range = document.createRange();
    range.selectNodeContents(el);
    return [...range.getClientRects()].some((r) => outside(r, bounds));
  };
  const isShown = (el) => {
    const r = el.getBoundingClientRect();
    return el.checkVisibility({ checkOpacity: true }) && r.width > 0 && r.height > 0;
  };
  const shown = (selector) => [...document.querySelectorAll(selector)].filter(isShown);
  const tooWide = (el) => el.scrollWidth > el.clientWidth + 1;
  const cutBelow = (el) => ["hidden", "clip"].includes(getComputedStyle(el).overflowY) && el.scrollHeight > el.clientHeight + 1;
  const textClipped = (el, bounds) => textOverflows(el, bounds) || textOverflows(el, innerBounds(el)) || tooWide(el) || cutBelow(el);

  const documentIssues = () => {
    const width = document.documentElement.scrollWidth;
    return width > vw + 1 ? [`document scrollWidth ${width} > ${vw}`] : [];
  };
  const regionIssues = (sel) => shown(sel).flatMap((el) => {
    const { left, right } = el.getBoundingClientRect();
    return [
      ...(left < -1 || right > vw + 1 ? [`${sel} extends outside viewport [${left.toFixed(1)}, ${right.toFixed(1)}] vs 0..${vw}`] : []),
      ...(enforceTableFit && sel === ".grid-scroll" && tooWide(el) ? [`.grid-scroll overflows horizontally (${el.scrollWidth} > ${el.clientWidth})`] : []),
    ];
  });

  const linkIssue = (el) => {
    if (tooWide(el)) return `table link overflows cell: ${labelOf(el)}`;
    const span = el.querySelector(":scope > span");
    if (!span) return null;
    const visible = span.getBoundingClientRect().width;
    const legible = Math.min(span.scrollWidth, 64);
    return visible + 1 < legible ? `table link text crushed (${visible.toFixed(1)}px < ${legible.toFixed(1)}px): ${labelOf(el)}` : null;
  };
  // Row links, controls, status badges, and timestamps must stay inside their cell's content box, and status
  // badges/timestamps/buttons must never clip their own text.
  const cellIssue = (el) => {
    const td = el.closest("td, th");
    if (!td) return null;
    const cell = innerBounds(td);
    if ([...el.getClientRects()].some((rect) => outside(rect, cell))) return `table element clipped by cell: ${labelOf(el)}`;
    if (el.matches(".state, time, button")) return textClipped(el, cell) ? `table text clipped: ${labelOf(el)}` : null;
    return el.matches("a.row-link") ? linkIssue(el) : null;
  };

  // Visible controls, status labels, timestamps, and inspector/drawer text outside tables.
  const controlIssue = (el) => {
    const host = el.closest("aside.inspector, .mobile-nav")?.getBoundingClientRect() ?? { left: 0, right: vw };
    const { left, right } = el.getBoundingClientRect();
    if (left < host.left - 1 || right > host.right + 1) {
      return `control extends outside container: ${labelOf(el)} (${left.toFixed(1)}..${right.toFixed(1)} vs ${host.left.toFixed(1)}..${host.right.toFixed(1)})`;
    }
    if (el.matches(".state, time, .check-history .row > span, .check-history .under, .facts dd")) {
      return textClipped(el, [host.left, host.right]) ? `status or detail text clipped: ${labelOf(el)}` : null;
    }
    return el.matches(".choice") && tooWide(el) ? `choice control clipped: ${labelOf(el)}` : null;
  };
  const controls = [
    "header.top button",
    "header.top a",
    "main.workspace button",
    "main.workspace .state",
    'main.workspace input:not([type="hidden"]):not(.sr):not([aria-hidden="true"])',
    "aside.inspector button",
    "aside.inspector a",
    'aside.inspector input:not([type="hidden"]):not(.sr):not([aria-hidden="true"])',
    "aside.inspector select",
    "aside.inspector .state",
    "aside.inspector time",
    "aside.inspector .check-history .row > span",
    "aside.inspector .check-history .under",
    "aside.inspector .facts dd",
    ".mobile-nav button",
    ".mobile-nav a",
  ];

  return [
    ...documentIssues(),
    ...["header.top", "main.workspace", "aside.inspector", ".grid-scroll", ".mobile-nav"].flatMap(regionIssues),
    ...shown(".grid-scroll td a, .grid-scroll td button, .grid-scroll td .state, .grid-scroll td time").map(cellIssue),
    ...shown(controls.join(", ")).filter((el) => !el.closest(".grid-scroll")).map(controlIssue),
  ].filter((issue) => issue !== null);
}
