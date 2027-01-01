import { expect, test, type Page } from "@playwright/test";
import { cutOff, look, t } from "../amharic";
import { codeFromMail, invitationLink, openApp, scan, signedInAs } from "../people";
import { seed, webhookURL, type Person } from "../stack";

const { people, tenants, clients } = seed;
const studio = `/console/t/${tenants.studio.slug}`;
test.use({ locale: "am" });

// First, since it waits while the others run.
test("a Tenant that asks for the password again, in Amharic", async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto("/account/sign-in");
  await signInHere(page, people.amharic_again);
  await page.waitForTimeout(61_000); // its Tenant Policy asks again after a minute, the shortest there is
  const heading = page.getByRole("heading", { level: 1 });
  await openApp(page, clients.shop);
  await expect(heading).toHaveText(t("login.reauth.title"));
  await look(page, "step-password-again");
});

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
  await signIn(other, people.amharic);
  await expect(other.getByRole("heading", { level: 1 })).toHaveText(t("login.mfa.title"));
  await look(other, "second-factor");

  // The code of the message, and the new password. This signs out everywhere.
  await page.getByLabel(t("login.mfa.code_label"), { exact: true }).fill(await codeFromMail(people.amharic.email));
  await page.getByRole("button", { name: t("login.continue") }).click();
  await expect(page.getByLabel(t("login.newpw.label"), { exact: true })).toBeVisible();
  await look(page, "reset-password");
  await page.getByLabel(t("login.newpw.label"), { exact: true }).fill("another long password");
  await page.getByLabel(t("login.newpw.confirm")).fill("another long password");
  await page.getByRole("button", { name: t("login.newpw.submit") }).click();
  await expect(page.getByText(t("login.reset.done"))).toBeVisible();
  await look(page, "reset-done");

  await page.goto("/login/logged-out");
  await look(page, "logged-out");
  await page.goto("/login?authRequest=made-up");
  await look(page, "error");
});

test("every other step a Tenant can ask for, in Amharic", async ({ page, browser }) => {
  const person = people.amharic_steps;
  const phone = `+2519${String(Date.now()).slice(-8)}`;
  const heading = page.getByRole("heading", { level: 1 });
  await openApp(page, clients.shop);
  await signIn(page, person);
  await expect(heading).toHaveText(t("login.verify.phone_title"));
  await look(page, "step-phone");
  await page.getByLabel(t("login.phone.label")).fill(phone);
  await page.getByRole("button", { name: t("login.code.send") }).click();
  await expect(page.getByLabel(t("login.mfa.code_label"), { exact: true })).toBeVisible();
  await look(page, "step-phone-code");
  await page.getByLabel(t("login.mfa.code_label"), { exact: true }).fill(await codeFromMail(`${phone.slice(1)}@sms.invalid`));
  await page.getByRole("button", { name: t("login.mfa.verify") }).click();

  await expect(heading).toHaveText(t("login.newpw.title"));
  await look(page, "step-password");
  const password = "a password that harar accepts";
  await page.getByLabel(t("login.newpw.current")).fill(person.password);
  await page.getByLabel(t("login.newpw.label"), { exact: true }).fill(password);
  await page.getByLabel(t("login.newpw.confirm")).fill(password);
  await page.getByRole("button", { name: t("login.newpw.submit") }).click();
  await signedInAs(page, clients.shop);

  const other = await (await browser.newContext({ locale: "am" })).newPage();
  await openApp(other, clients.shop);
  await signIn(other, { ...person, password });
  await expect(other.getByRole("heading", { level: 1 })).toHaveText(t("login.limit.title"));
  await look(other, "step-limit");
});

test("the account portal in Amharic", async ({ page, browser }) => {
  await page.goto("/account/sign-in");
  await look(page, "portal-sign-in");
  await signInHere(page, people.amharic_portal);
  for (const section of ["", "/identifiers", "/security", "/sessions", "/tenants", "/consents", "/activity", "/delete"]) {
    expect((await page.goto(`/account${section}`))?.status()).toBe(200);
    await look(page, `portal${section.replace("/", "-")}`);
  }

  await page.goto("/account/security");
  await page.getByRole("button", { name: t("account.totp.add") }).click();
  await look(page, "portal-enroll");
  await page.getByLabel(t("login.mfa.code_label"), { exact: true }).fill(await (await scan(page)).code());
  await page.getByRole("button", { name: t("login.mfa.verify") }).click();
  await expect(page.getByText(t("login.codes.intro"))).toBeVisible();
  await look(page, "portal-codes");

  const other = await (await browser.newContext({ locale: "am" })).newPage();
  await other.goto("/account/sign-in");
  await signInHere(other, people.amharic_portal);
  await other.goto("/account/confirm?next=security");
  await look(other, "portal-confirm");

  await page.goto("/account/delete");
  await page.getByRole("button", { name: t("account.nav.delete") }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(t("account.deleted.title"));
  await look(page, "portal-deleted");
  await page.goto("/account/sign-in");
  await fillPortalSignIn(page, people.amharic_portal);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(t("account.keep.title"));
  await look(page, "portal-keep");
});

test("the Tenant console in Amharic", async ({ page }) => {
  await page.goto("/account/sign-in");
  await signInHere(page, people.amharic_admin);
  const show = async (path: string, name: string) => {
    expect((await page.goto(`${studio}/${path}`))?.status()).toBe(200);
    await look(page, `console-${name}`);
  };
  for (const name of ["members", "invitations", "clients", "attributes", "policy", "branding", "webhooks", "audit"]) await show(name, name);
  await page.goto("/console"); // the Tenants to choose from
  await look(page, "console-tenants");
  expect((await page.goto(`/console/t/${tenants.lalibela.slug}/members`))?.status()).toBe(403); // no second factor yet
  await look(page, "console-blocked");
  await show(`members/${people.amharic_admin.members.studio}`, "member");
  await show("branding/messages/invitation/email/am", "message");

  // The pages of one Client, and the one that shows its secret.
  await page.goto(`${studio}/clients`);
  await page.locator("#service-name").fill("የደንበኞች አገልግሎት");
  await page.locator("#service-auth").selectOption("client_secret_basic");
  await page.getByLabel("users:read").check();
  await page.getByRole("button", { name: t("console.clients.create_service") }).click();
  await expect(page.locator("dd.secret")).toBeVisible();
  await look(page, "console-secret");
  await page.getByRole("link", { name: t("login.continue") }).click();
  await look(page, "console-client");

  await page.goto(`${studio}/clients`);
  await page.locator("#app-name").fill("የሽያጭ መተግበሪያ");
  await page.locator("#app-auth").selectOption("client_secret_basic");
  await page.getByLabel(t("platform.client.redirect_uris"), { exact: true }).fill("https://crm.example.com/callback");
  await page.getByRole("button", { name: t("console.clients.create_app") }).click();
  await page.getByRole("link", { name: t("login.continue") }).click();
  const client = new URL(page.url()).pathname.replace(`${studio}/`, "").replace(/\?.*/, "");
  for (const name of ["roles", "claims", "policy"]) await show(`${client}/${name}`, `client-${name}`);

  await page.goto(`${studio}/webhooks`);
  await page.getByLabel("URL").fill(webhookURL);
  await page.getByLabel("membership.created").check();
  await page.getByRole("button", { name: t("console.add"), exact: true }).click();
  await page.getByRole("link", { name: t("login.continue") }).click();
  await page.getByRole("button", { name: t("console.webhook.test") }).click();
  await expect(page.getByRole("status")).toHaveText(t("console.done.webhook_tested"));
  await look(page, "console-webhook");
});

test("an Invitation in Amharic", async ({ page }) => {
  await page.goto("/account/sign-in");
  await signInHere(page, people.amharic_admin);
  const email = `selam-${Date.now()}@example.com`;
  await page.goto(`${studio}/invitations`);
  await page.getByLabel(t("console.identifier")).fill(email);
  await page.getByRole("button", { name: t("console.invite.submit") }).click();
  await expect(page.getByRole("status")).toHaveText(t("console.done.invited"));
  await look(page, "console-invited");
  await page.context().clearCookies();
  await page.goto(await invitationLink(email));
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

test("the sign-in page of the Platform console in Amharic", async ({ page }) => {
  await page.goto("/platform/sign-in");
  await look(page, "platform-sign-in");
});

async function signIn(page: Page, person: Person) {
  await page.getByLabel(t("login.identifier.label")).fill(person.email);
  await page.getByRole("button", { name: t("login.continue") }).click();
  await page.getByLabel(t("login.password.label")).fill(person.password);
  await page.getByRole("button", { name: t("login.submit"), exact: true }).click();
}

async function fillPortalSignIn(page: Page, person: Person) {
  await page.getByLabel(t("login.identifier.label")).fill(person.email);
  await page.getByLabel(t("login.password.label")).fill(person.password);
  await page.getByRole("button", { name: t("login.submit"), exact: true }).click();
}

async function signInHere(page: Page, person: Person) {
  await fillPortalSignIn(page, person);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(t("account.nav.profile"));
}
