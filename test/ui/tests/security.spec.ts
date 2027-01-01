import { expect, test, type Page } from "@playwright/test";
import { openApp, openPortal } from "../people";
import { iamURL, seed } from "../stack";

const { people, tenants } = seed;
const office = `/console/t/${tenants.office.slug}`;

const profileToken = (page: Page) => page.locator("form[action='/account/profile'] input[name=csrf]");

/** The status of a post of the profile form with these values, as this browser sends it. */
async function postProfile(page: Page, csrf: string, origin = iamURL) {
  const answer = await page.request.post("/account/profile", {
    form: { csrf, name: "Changed by another site" }, headers: { Origin: origin }, maxRedirects: 0,
  });
  return answer.status();
}

test("a form needs the CSRF token of this browser, and our Origin", async ({ page, browser }) => {
  await openPortal(page, people.forged);
  const name = page.getByLabel("Name", { exact: true });
  const stranger = await (await browser.newContext()).newPage();
  await openPortal(stranger, people.login);

  for (const csrf of ["", "A".repeat(43), await profileToken(stranger).inputValue()]) {
    await page.goto("/account");
    await name.fill("Changed by another site");
    await profileToken(page).evaluate((input: HTMLInputElement, v) => (input.value = v), csrf);
    const [answer] = await Promise.all([
      page.waitForResponse((r) => r.request().method() === "POST"),
      page.getByRole("button", { name: "Save" }).click(),
    ]);
    expect(answer.status()).toBe(403);
  }
  await page.goto("/account");
  const own = await profileToken(page).inputValue();
  expect(await postProfile(page, own, "https://evil.example")).toBe(403);
  await page.reload();
  await expect(name).toHaveValue(people.forged.name);

  // The same post with our Origin works, so it was the Origin that stopped it.
  expect(await postProfile(page, own)).toBe(303);
  await page.reload();
  await expect(name).toHaveValue("Changed by another site");
});

test("a form on another site is sent without the IAM Session", async ({ page }) => {
  await openPortal(page, people.login);
  const csrf = await profileToken(page).inputValue();
  await page.goto(seed.clients.notes.base_url); // another site, without a CSP that would stop the form
  const [answer] = await Promise.all([
    page.waitForResponse((r) => r.request().method() === "POST"),
    page.waitForURL(`${iamURL}/**`),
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
  const sent = await answer.request().allHeaders();
  expect(sent["origin"]).toBe(seed.clients.notes.base_url);
  expect(sent["cookie"] ?? "").not.toContain("iam_session"); // SameSite=Lax
  // A page of ours does send it, so its absence above means something.
  const own = await page.goto(`${iamURL}/account`);
  expect((await own!.request().allHeaders())["cookie"]).toContain("iam_session");
  await expect(page.getByLabel("Name", { exact: true })).toHaveValue(people.login.name);
});

test("every kind of page has the strict CSP, and it stops inline script", async ({ page }) => {
  const check = async (url: string) => {
    const answer = await page.goto(url);
    expect(answer?.status(), url).toBe(200);
    expect(page.url(), "no redirect to another page").toBe(new URL(url, iamURL).href);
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
    `${office}/clients/${seed.clients.notes.id}`,
    "/console/t/no-such-tenant/members",
  ]) {
    const answer = await page.goto(url);
    expect(answer?.status(), url).toBe(404);
    await expect(page.getByRole("main")).not.toContainText(people.login.email);
  }

  // A form on a page of ours, pointed at the Member of the other Tenant.
  await page.goto(`${office}/members/${people.member.members.office}`);
  const form = page.locator("form[action$='/revoke']");
  await form.evaluate((f: HTMLFormElement, [from, to]) => (f.action = f.action.replace(from!, to!)), [people.member.members.office, people.login.members.abay]);
  const [answer] = await Promise.all([page.waitForResponse((r) => r.request().method() === "POST"), form.getByRole("button").click()]);
  expect(answer.url()).toContain(people.login.members.abay!);
  expect(answer.status()).toBe(404);
});
