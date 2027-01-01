import { expect, test } from "@playwright/test";
import { openApp, openPortal } from "../people";
import { iamURL, seed } from "../stack";

const { people, tenants } = seed;
const office = `/console/t/${tenants.office.slug}`;

test("a form without the CSRF token of this browser changes nothing", async ({ page }) => {
  await openPortal(page, people.office_admin);
  for (const csrf of ["", "A".repeat(43)]) {
    await page.goto("/account");
    const before = await page.getByLabel("Name", { exact: true }).inputValue();
    await page.getByLabel("Name", { exact: true }).fill("Changed by another site");
    await page.locator("form[action='/account/profile'] input[name=csrf]").evaluate((input: HTMLInputElement, v) => (input.value = v), csrf);
    const [answer] = await Promise.all([
      page.waitForResponse((r) => r.request().method() === "POST"),
      page.getByRole("button", { name: "Save" }).click(),
    ]);
    expect(answer.status()).toBe(403);
    await page.goto("/account");
    await expect(page.getByLabel("Name", { exact: true })).toHaveValue(before);
  }
});

test("another site cannot post a form, even with a token", async ({ page }) => {
  await openPortal(page, people.office_admin);
  const csrf = await page.locator("form[action='/account/profile'] input[name=csrf]").inputValue();
  await page.goto(seed.clients.notes.base_url); // another site, without a CSP that would stop the form
  const [answer] = await Promise.all([
    page.waitForResponse((r) => r.request().method() === "POST"),
    page.evaluate(
      ([url, token]) => {
        const form = document.createElement("form");
        form.method = "post";
        form.action = `${url}/account/profile`;
        for (const [name, value] of [["csrf", token!], ["name", "Changed by another site"]] as const) {
          form.append(Object.assign(document.createElement("input"), { name, value }));
        }
        document.body.append(form);
        form.submit();
      },
      [iamURL, csrf],
    ),
  ]);
  // The cookies are SameSite=Lax, so the post comes without a session.
  expect(answer.request().headers()["cookie"] ?? "").not.toContain("iam_session");
  await page.goto(`${iamURL}/account`);
  await expect(page.getByLabel("Name", { exact: true })).toHaveValue(people.office_admin.name);
});

test("every kind of page has the strict CSP, and it stops inline script", async ({ page }) => {
  const check = async (url: string) => {
    const answer = await page.goto(url);
    const csp = answer?.headers()["content-security-policy"] ?? "";
    for (const rule of ["default-src 'self'", "script-src 'self'", "style-src 'self'", "base-uri 'none'", "frame-ancestors 'none'"]) {
      expect(csp.split("; "), url).toContain(rule);
    }
    expect(answer?.headers()["x-frame-options"], url).toBe("DENY");
    const ran = await page.evaluate(() => {
      const script = document.createElement("script");
      script.textContent = "window.injected = true";
      document.body.append(script);
      return "injected" in window;
    });
    expect(ran, url).toBe(false);
  };
  await openApp(page, seed.clients.shop);
  await check(page.url()); // the sign-in page
  await openPortal(page, people.office_admin);
  for (const url of ["/account", "/account/security", `${office}/members`, `${office}/policy`, "/platform/sign-in"]) await check(url);
});

test("another Tenant, and an ID of another Tenant, answer 404", async ({ page }) => {
  await openPortal(page, people.office_admin);
  const own = await page.goto(`${office}/members/${people.member.members.office}`);
  expect(own?.status()).toBe(200);
  for (const url of [
    `/console/t/${tenants.abay.slug}/members`,
    `/console/t/${tenants.abay.slug}/members/${people.login.members.abay}`,
    `${office}/members/${people.login.members.abay}`,
    "/console/t/no-such-tenant/members",
  ]) {
    const answer = await page.goto(url);
    expect(answer?.status(), url).toBe(404);
    await expect(page.getByRole("main")).not.toContainText(people.login.email);
  }
});
