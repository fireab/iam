import { expect, test, type Page } from "@playwright/test";
import { cutOff, look, t } from "../amharic";
import { linkFromMail, openApp, scan } from "../people";
import { seed } from "../stack";

const { people, tenants, clients } = seed;
const office = `/console/t/${tenants.office.slug}`;
test.use({ locale: "am" });

test("the check finds text that is cut off", async ({ page }) => {
  await page.goto("/account/sign-in");
  expect(await page.evaluate(cutOff)).toEqual([]);
  for (const [style, problem] of [
    ["h1 { line-height: .5 }", "letters"],
    ["h1 { height: 10px; overflow: hidden }", "cut by <h1>"],
    ["h1 { white-space: nowrap; width: 20px; overflow-x: clip }", "cut by <h1>"],
    ["h1 { position: relative; left: -2000px }", "outside the page"],
    ["main { min-width: 3000px }", "scrolls sideways"],
  ] as const) {
    // The CSP allows no inline style; the browser's own style sheets are not under it.
    const sheet = await page.evaluateHandle((css) => {
      const s = new CSSStyleSheet();
      s.replaceSync(css);
      document.adoptedStyleSheets = [s];
      return s;
    }, style);
    expect((await page.evaluate(cutOff)).join("\n"), style).toContain(problem);
    await sheet.dispose();
  }
});

test("the login flow in Amharic", async ({ page, browser }) => {
  await openApp(page, clients.vault);
  await look(page, "sign-in");
  await page.getByLabel(t("login.identifier.label")).fill(people.amharic.email);
  await page.getByRole("button", { name: t("login.continue") }).click();
  await look(page, "password");
  await page.getByLabel(t("login.password.label")).fill("wrong");
  await page.getByRole("button", { name: t("login.submit"), exact: true }).click();
  await expect(page.getByRole("alert")).toHaveText(t("login.error.credentials"));
  await look(page, "password-wrong");
  await page.getByLabel(t("login.password.label")).fill(people.amharic.password);
  await page.getByRole("button", { name: t("login.submit"), exact: true }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(t("login.enroll.title"));
  await look(page, "enroll");
  const app = await scan(page);
  await page.getByLabel(t("login.mfa.code_label"), { exact: true }).fill(await app.code());
  await page.getByRole("button", { name: t("login.mfa.verify") }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(t("login.codes.title"));
  await look(page, "recovery-codes");
  await page.getByRole("link", { name: t("login.codes.continue") }).click();
  await expect(page.getByText("Signed in.", { exact: true })).toBeVisible();

  await openApp(page, clients.shop);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(t("login.tenant.title"));
  await look(page, "chooser");
  await openApp(page, clients.notes);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(t("login.consent.title"));
  await look(page, "consent");

  await page.goto("/login/reset");
  await look(page, "reset");
  await page.getByLabel(t("login.contact.label")).fill(people.amharic.email);
  await page.getByRole("button", { name: t("login.code.send") }).click();
  await expect(page.getByLabel(t("login.mfa.code_label"), { exact: true })).toBeVisible();
  await look(page, "reset-code");

  // A new browser: the second factor is asked for.
  const other = await (await browser.newContext({ locale: "am" })).newPage();
  await openApp(other, clients.vault);
  await other.getByLabel(t("login.identifier.label")).fill(people.amharic.email);
  await other.getByRole("button", { name: t("login.continue") }).click();
  await other.getByLabel(t("login.password.label")).fill(people.amharic.password);
  await other.getByRole("button", { name: t("login.submit"), exact: true }).click();
  await expect(other.getByRole("heading", { level: 1 })).toHaveText(t("login.mfa.title"));
  await other.getByText(t("login.mfa.recovery_summary")).click();
  await look(other, "second-factor");
});

test("the account portal in Amharic", async ({ page }) => {
  await page.goto("/account/sign-in");
  await look(page, "portal-sign-in");
  await signInHere(page, people.login);
  for (const section of ["", "/identifiers", "/security", "/sessions", "/tenants", "/consents", "/activity", "/delete"]) {
    expect((await page.goto(`/account${section}`))?.status()).toBe(200);
    await look(page, `portal${section.replace("/", "-")}`);
  }
});

test("the Tenant console in Amharic", async ({ page }) => {
  await page.goto("/account/sign-in");
  await signInHere(page, people.office_admin);
  const show = async (path: string, name: string) => {
    expect((await page.goto(`${office}/${path}`))?.status()).toBe(200);
    await look(page, `console-${name}`);
  };
  for (const name of ["members", "invitations", "clients", "attributes", "policy", "branding", "webhooks", "audit"]) await show(name, name);
  await show(`members/${people.member.members.office}`, "member");
  await show("branding/messages/invitation/email/am", "message");

  // The pages of one Client, and the one that shows its secret.
  await page.goto(`${office}/clients`);
  await page.locator("#service-name").fill("የደንበኞች አገልግሎት");
  await page.locator("#service-auth").selectOption("client_secret_basic");
  await page.getByLabel("users:read").check();
  await page.getByRole("button", { name: t("console.clients.create_service") }).click();
  await expect(page.locator("dd.secret")).toBeVisible();
  await look(page, "console-secret");
  await page.getByRole("link", { name: t("login.continue") }).click();
  await look(page, "console-client");
});

test("an Invitation in Amharic", async ({ page }) => {
  await page.goto("/account/sign-in");
  await signInHere(page, people.office_admin);
  const email = `selam-${Date.now()}@example.com`;
  await page.goto(`${office}/invitations`);
  await page.getByLabel(t("console.identifier")).fill(email);
  await page.getByRole("button", { name: t("console.invite.submit") }).click();
  await expect(page.getByRole("status")).toHaveText(t("console.done.invited"));
  await look(page, "console-invited");
  await page.context().clearCookies();
  await page.goto(await linkFromMail(email, /http:\/\/localhost:18180\/invite\/\S+/));
  await look(page, "invite");
  await page.getByLabel(t("login.newpw.confirm")).fill("a long password for Selam");
  await page.locator("#new_password").fill("a long password for Selam");
  await page.getByRole("button", { name: t("invite.submit") }).click();
  await expect(page.getByRole("button", { name: t("invite.accept") })).toBeVisible();
  await look(page, "invite-answer");
  await page.getByRole("button", { name: t("invite.accept") }).click();
  await expect(page.getByText(t("invite.app"))).toBeVisible();
  await look(page, "invite-accepted");
});

async function signInHere(page: Page, person: { email: string; password: string }) {
  await page.getByLabel(t("login.identifier.label")).fill(person.email);
  await page.getByLabel(t("login.password.label")).fill(person.password);
  await page.getByRole("button", { name: t("login.submit"), exact: true }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(t("account.nav.profile"));
}
