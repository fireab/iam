// The Amharic pages: their texts, and whether one can read all of them.
import { expect, test, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import path from "node:path";

const root = path.resolve(__dirname, "../..");
const texts = JSON.parse(readFileSync(path.join(root, "internal/web/locales/active.am.json"), "utf8")) as Record<string, string>;

/** The Amharic text of a key. */
export function t(key: string) {
  const text = texts[key];
  if (!text) throw new Error(`no Amharic text ${key}`);
  return text;
}

// Every page is looked at on a small phone and on a desktop.
const widths = [360, 1280];

/**
 * Checks that a page is in Amharic and that none of its text is cut off, and
 * keeps a picture of it for a person to read. That each word is translated is
 * a Go test's work (TestNoHardCodedText).
 */
export async function look(page: Page, name: string) {
  await expect(page.locator("html")).toHaveAttribute("lang", "am");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(/\p{Script=Ethiopic}/u);
  // Also what one has to open first.
  await page.locator("details").evaluateAll((all) => all.forEach((d) => ((d as HTMLDetailsElement).open = true)));
  const size = page.viewportSize()!;
  for (const width of widths) {
    await page.setViewportSize({ width, height: 900 });
    expect.soft(await page.evaluate(cutOff), `${name} at ${width} px`).toEqual([]);
    const file = `amharic-${name}-${width}.png`;
    const picture = path.join(root, "deploy/uitest/results/amharic", file);
    await page.screenshot({ path: picture, fullPage: true, mask: [page.locator(".secret")] });
    await test.info().attach(file, { path: picture, contentType: "image/png" });
  }
  await page.setViewportSize(size);
}

/** Runs in the page: what of its text one cannot see whole. */
export function cutOff() {
  const problems: string[] = [];
  const pen = document.createElement("canvas").getContext("2d")!;
  const pageWidth = document.documentElement.clientWidth;
  if (document.documentElement.scrollWidth > pageWidth) problems.push("the page scrolls sideways");

  const scrolls = (el: Element | null): boolean =>
    !!el && (["auto", "scroll"].includes(getComputedStyle(el).overflowX) || scrolls(el.parentElement));
  const check = (el: Element, text: string, lineHeight: number) => {
    const style = getComputedStyle(el);
    pen.font = `${style.fontStyle} ${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
    const ink = pen.measureText(text);
    const height = ink.actualBoundingBoxAscent + ink.actualBoundingBoxDescent;
    if (height > lineHeight + 0.5) problems.push(`letters ${height} px high in a line of ${lineHeight} px: ${text}`);
    return ink.width;
  };

  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const text = walker.currentNode.textContent!.trim();
    const el = walker.currentNode.parentElement!;
    if (!text || el instanceof HTMLOptionElement || !el.checkVisibility()) continue;
    const range = document.createRange();
    range.selectNodeContents(walker.currentNode);
    const style = getComputedStyle(el);
    check(el, text, parseFloat(style.lineHeight) || parseFloat(style.fontSize));
    for (const box of range.getClientRects()) {
      if (box.left < -0.5 || (box.right > pageWidth + 0.5 && !scrolls(el))) problems.push(`outside the page: ${text}`);
    }
    for (let up: Element | null = el; up; up = up.parentElement) {
      const { overflowX, overflowY } = getComputedStyle(up);
      const hidden = [overflowX, overflowY].some((o) => o === "hidden" || o === "clip");
      if (hidden && (up.scrollWidth > up.clientWidth + 1 || up.scrollHeight > up.clientHeight + 1)) problems.push(`cut by <${up.localName}>: ${text}`);
    }
  }
  // A browser cuts what does not fit in a field, without a scroll bar.
  for (const field of document.querySelectorAll<HTMLInputElement | HTMLSelectElement>("input[type=text], select")) {
    if (!field.checkVisibility()) continue;
    const shown = field instanceof HTMLSelectElement ? (field.selectedOptions[0]?.text ?? "") : field.value || field.placeholder;
    if (!/\p{Script=Ethiopic}/u.test(shown)) continue;
    const style = getComputedStyle(field);
    const arrow = field instanceof HTMLSelectElement ? 16 : 0;
    const room = field.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight) - arrow;
    const width = check(field, shown, field.clientHeight);
    if (width > room + 0.5) problems.push(`${Math.round(width)} px of text in a field of ${Math.round(room)} px: ${shown}`);
  }
  return problems;
}
