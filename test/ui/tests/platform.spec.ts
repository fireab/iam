import { expect, test, type Route } from "@playwright/test";
import { look, t } from "../amharic";
import { addPasskeyDevice, formWith, openApp, openPortal, signIn } from "../people";
import { iamURL, seed, setupLink } from "../stack";

const { people, tenants } = seed;

// One test: the setup link works once, and the passkey it makes stays in the
// device of this browser.
test("the first Platform Admin suspends and restores a Tenant and adds a Member directly (F14)", async ({ page, browser }) => {
  await addPasskeyDevice(page);

  // The language of a context is fixed, and a new one would not have the passkey.
  const inAmharic = (r: Route) => r.continue({ headers: { ...r.request().headers(), "accept-language": "am" } });
  await test.step("the setup page in Amharic", async () => {
    await page.route("**/platform/**", inAmharic);
    await page.goto(setupLink);
    await look(page, "platform-setup");
    await page.unroute("**/platform/**");
  });

  await test.step("register the passkey and sign in with a reason", async () => {
    await page.goto(setupLink);
    await page.getByRole("button", { name: "Create a passkey" }).click();
    await expect(page.getByText("The passkey is registered. Sign in with it now.")).toBeVisible();
    await page.getByLabel("Reason").fill("UI-TEST-1");
    await page.getByRole("button", { name: /passkey/ }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Tenants" })).toBeVisible();
    await expect(page.getByText("This visit: UI-TEST-1")).toBeVisible();
  });

  let account = "";
  await test.step("find the Account", async () => {
    await page.getByRole("link", { name: "Accounts" }).click();
    await page.getByLabel("Email address, phone number, username or ID").fill(people.assigned.email);
    await page.getByRole("button", { name: "Find" }).click();
    await expect(page.getByRole("main")).toContainText(people.assigned.name);
    account = await page.getByRole("main").getByText(/^acc_/).first().innerText();
  });

  const workshop = `/platform/tenants/${tenants.workshop.id}`;
  await test.step("add a Member directly, never without a reason", async () => {
    await page.goto(workshop);
    const form = formWith(page, "Add a Member directly");
    await form.getByLabel("Account ID").fill(account);
    await form.getByLabel("Tenant Admin").check();
    await form.getByLabel("Reason").fill("   "); // the browser itself refuses an empty one
    await form.getByRole("button").click();
    await expect(page.getByRole("alert")).toHaveText("Enter a reason of at most 500 characters.");

    await form.getByLabel("Account ID").fill(account);
    await form.getByLabel("Tenant Admin").check();
    await form.getByLabel("Reason").fill("UI-TEST-2 first Tenant Admin");
    await form.getByRole("button").click();
    await expect(page.getByRole("status")).toHaveText("The Member is added.");
  });

  const aster = await (await browser.newContext()).newPage();
  const consolePage = `/console/t/${tenants.workshop.slug}/members`;
  await openPortal(aster, people.assigned);
  expect((await aster.goto(consolePage))?.status()).toBe(200);

  await test.step("suspend the Tenant", async () => {
    const form = formWith(page, "Suspend the Tenant");
    await form.getByLabel("Reason").fill("UI-TEST-3 unpaid");
    await form.getByRole("button").click();
    await expect(page.getByRole("status")).toHaveText("The Tenant is suspended.");
    expect((await aster.goto(consolePage))?.status()).toBe(404);
  });

  await test.step("restore it", async () => {
    const form = formWith(page, "Restore the Tenant");
    await form.getByLabel("Reason").fill("UI-TEST-4 paid");
    await form.getByRole("button").click();
    await expect(page.getByRole("status")).toHaveText("The Tenant is restored.");
    expect((await aster.goto(consolePage))?.status()).toBe(200);
  });

  await test.step("the audit log has every reason", async () => {
    await page.getByRole("link", { name: "Its audit log" }).click();
    for (const reason of ["UI-TEST-2 first Tenant Admin", "UI-TEST-3 unpaid", "UI-TEST-4 paid"]) {
      await expect(page.getByRole("main")).toContainText(reason);
    }
  });

  await test.step("the same pages in Amharic", async () => {
    await page.route("**/platform/**", inAmharic);
    for (const path of ["tenants", `tenants/${tenants.workshop.id}`, "accounts", `accounts/${account}`, "clients", `clients/${seed.clients.shop.id}`,
      "confirm?next=/platform/tenants", "admins", "keys", "passkeys", "audit"]) {
      expect((await page.goto(`/platform/${path}`))?.status()).toBe(200);
      await look(page, `platform-${path.replace(/\?.*/, "").replace(/\/.*/, "-one")}`);
    }
    await page.goto("/platform/clients");
    const form = formWith(page, t("platform.client.create"));
    await form.getByLabel(t("platform.name")).fill("የሙከራ መተግበሪያ");
    await form.getByLabel(t("platform.client.auth_method")).selectOption("client_secret_basic");
    await form.getByLabel(t("platform.client.redirect_uris"), { exact: true }).fill("https://app.example.com/callback");
    await form.getByLabel(t("platform.reason")).fill("UI-TEST-5");
    await form.getByRole("button").click();
    await expect(page.locator(".secret")).toBeVisible();
    await look(page, "platform-secret");
  });
});

test("the password of an ordinary Account does not open the Platform console", async ({ page }) => {
  await openApp(page, seed.clients.shop);
  await signIn(page, people.login);
  await expect(page.getByText("Signed in.", { exact: true })).toBeVisible();
  await page.goto(`${iamURL}/platform/tenants`);
  await expect(page.getByRole("heading", { name: "Sign in to the Platform console" })).toBeVisible();
});
