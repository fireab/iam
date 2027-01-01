import { expect, test } from "@playwright/test";
import { addPasskeyDevice, openApp, openPortal, scan, signedInAs, signIn } from "../people";
import { seed } from "../stack";

const { shop, vault, notes } = seed.clients;
const { people, tenants } = seed;

test("a Member signs in with email and password (F1)", async ({ page }) => {
  await openApp(page, shop);
  await signIn(page, people.login);
  expect(await signedInAs(page, shop)).toMatchObject({ tenant_id: tenants.abay.id, email: people.login.email });
});

test("a wrong password and an unknown address get the same answer", async ({ page }) => {
  const answers: string[] = [];
  for (const person of [people.login, { ...people.login, email: "nobody-at-all@example.com" }]) {
    await openApp(page, shop);
    await signIn(page, person, "not the right password");
    await expect(page.getByRole("alert")).toHaveText("The sign-in details or password are incorrect.");
    answers.push((await page.getByRole("main").innerText()).replace(person.email, ""));
  }
  expect(answers[1]).toBe(answers[0]);
});

test("a Member of two Tenants chooses one (F1)", async ({ page }) => {
  await openApp(page, shop);
  await signIn(page, people.chooser);
  await expect(page.getByRole("heading", { name: "Choose an organization" })).toBeVisible();
  await expect(page.getByRole("button")).toHaveText([tenants.abay.name, tenants.nile.name]);
  await page.getByRole("button", { name: tenants.nile.name }).click();
  expect(await signedInAs(page, shop)).toMatchObject({ tenant_id: tenants.nile.id });
});

test("a Member adds a passkey and signs in with it", async ({ page }) => {
  await addPasskeyDevice(page);
  await openPortal(page, people.passkey, "Password and security");
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("status")).toHaveText("The passkey is added.");
  await page.getByRole("button", { name: "Sign out" }).click();

  await openApp(page, shop);
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  expect(await signedInAs(page, shop)).toMatchObject({ tenant_id: tenants.abay.id, email: people.passkey.email });
});

test("a stricter Tenant asks for a second factor, now and at the next sign-in (F2)", async ({ page, browser }) => {
  await openApp(page, shop);
  await signIn(page, people.stepup);
  await signedInAs(page, shop); // abay asks for nothing more

  // The same browser opens the Client of the strict Tenant: no password
  // again, but a second factor to set up.
  await openApp(page, vault);
  await expect(page.getByRole("heading", { name: "Set up two-step verification" })).toBeVisible();
  const app = await scan(page);
  await page.getByLabel("Code", { exact: true }).fill(await app.code());
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page.getByRole("heading", { name: "Save your recovery codes" })).toBeVisible();
  const recoveryCodes = await page.getByRole("listitem").allInnerTexts();
  await page.getByRole("link", { name: "I saved them, continue" }).click();
  expect(await signedInAs(page, vault)).toMatchObject({ tenant_id: tenants.lalibela.id });

  // Another browser, signed in with the password only: the code of the app.
  const other = await (await browser.newContext()).newPage();
  await openApp(other, shop);
  await signIn(other, people.stepup);
  await signedInAs(other, shop);
  await openApp(other, vault);
  await expect(other.getByRole("heading", { name: "Two-step verification" })).toBeVisible();
  await other.getByLabel("Code", { exact: true }).fill(await app.code());
  await other.getByRole("button", { name: "Verify" }).click();
  await signedInAs(other, vault);

  // A third one, without the phone: a recovery code.
  const third = await (await browser.newContext()).newPage();
  await openApp(third, vault);
  await signIn(third, people.stepup);
  await third.getByText("Use a recovery code instead").click();
  await third.getByLabel("Recovery code").fill(recoveryCodes[0]!);
  await third.getByRole("button", { name: "Verify" }).last().click();
  await signedInAs(third, vault);
});

test("a Third-party Client gets access only with Consent", async ({ page }) => {
  await openApp(page, notes);
  await signIn(page, people.consent);
  await expect(page.getByRole("heading", { name: "Allow access?" })).toBeVisible();
  await expect(page.getByText(`Notes wants to use your account in ${tenants.abay.name}.`)).toBeVisible();
  await expect(page.getByText("See your email address")).toBeVisible();
  await page.getByRole("button", { name: "Don't allow" }).click();
  await expect(page.getByText("authorization failed: access_denied")).toBeVisible();

  await openApp(page, notes);
  await page.getByRole("button", { name: "Allow", exact: true }).click();
  expect(await signedInAs(page, notes)).toMatchObject({ tenant_id: tenants.abay.id });

  await openApp(page, notes); // and is not asked again
  await signedInAs(page, notes);
});

test("signing out of one Client ends the IAM Session for all (F3, F9)", async ({ page, browser }) => {
  await openApp(page, shop);
  await signIn(page, people.logout);
  const { sub } = await signedInAs(page, shop);
  await openApp(page, notes); // no password: single sign-on
  await page.getByRole("button", { name: "Allow", exact: true }).click();
  await signedInAs(page, notes);

  await page.goto(shop.base_url);
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByText("Not signed in.")).toBeVisible();
  expect(page.url()).toBe(`${shop.base_url}/`);

  await openApp(page, notes);
  await expect(page.getByLabel("Email address, phone number or username")).toBeVisible();

  // Both Clients were told (back-channel logout). The Tenant's audit log
  // has it, once the worker has sent them.
  const admin = await (await browser.newContext()).newPage();
  await openPortal(admin, people.abay_admin);
  await expect(async () => {
    await admin.goto(`/console/t/${tenants.abay.slug}/audit?action=logout.backchannel_sent&subject=acc_${String(sub).replace(/^acc_/, "")}`);
    await expect(admin.locator(".audit > li")).toHaveCount(2, { timeout: 1000 });
  }).toPass({ timeout: 20_000 });
});
