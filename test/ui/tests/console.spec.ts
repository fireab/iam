import { expect, test, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { formWith, invitationLink, openPortal } from "../people";
import { seed, webhookURL } from "../stack";

const { people, tenants } = seed;
const office = `/console/t/${tenants.office.slug}`;

/** Registers an application of the Tenant and shows its page. */
async function registerApp(page: Page, name: string) {
  await page.goto(`${office}/clients`);
  const form = formWith(page, "Register an application");
  await form.getByLabel("Name", { exact: true }).fill(name);
  await form.getByLabel("Client authentication").selectOption("client_secret_basic");
  await form.getByLabel("Redirect URIs, one per line", { exact: true }).fill("https://crm.example.com/callback");
  await form.getByRole("button", { name: "Register an application" }).click();
  await expect(page.getByText("Copy it now. It is not shown again")).toBeVisible();
  const secret = await page.locator("dd.secret").innerText();
  await page.getByRole("link", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  return secret;
}

test.beforeEach(async ({ page }) => {
  await openPortal(page, people.office_admin, "Organizations");
  await page.getByRole("link", { name: "Manage this organization" }).click();
  await expect(page).toHaveURL(new RegExp(`${office}/members$`));
});

test("add a person, who sets a password and joins (F7, F8)", async ({ page, browser }) => {
  const email = `hana-${Date.now()}@example.com`;
  await page.getByRole("navigation").getByRole("link", { name: "Invitations" }).click();
  await page.getByLabel("Email address or phone number").fill(email);
  await page.getByLabel("Full name").fill("Hana New");
  await page.getByLabel("How they get started").selectOption("email_link");
  await page.getByRole("button", { name: "Send the invitation" }).click();
  await expect(page.getByRole("status")).toHaveText("The person is invited.");
  await expect(page.getByRole("main").getByRole("listitem").filter({ hasText: email })).toContainText("Pending");

  const hana = await (await browser.newContext()).newPage();
  await hana.goto(await invitationLink(email));
  await expect(hana.getByText(`invited you to join ${tenants.office.name}.`)).toBeVisible();
  await hana.getByLabel("Your new password").fill("a long password for Hana");
  await hana.getByLabel("Repeat the new password").fill("a long password for Hana");
  await hana.getByRole("button", { name: "Continue" }).click();
  await hana.getByRole("button", { name: "Accept" }).click();
  await expect(hana.getByText(`You are now a member of ${tenants.office.name}.`)).toBeVisible();

  await page.goto(`${office}/members?identifier=${encodeURIComponent(email)}`);
  await expect(page.getByRole("row").filter({ hasText: email })).toContainText("Active");
});

test("make a Role and give it to a Member", async ({ page }) => {
  await registerApp(page, "Role test");
  await page.getByRole("link", { name: "Roles and Permissions" }).click();
  const permission = formWith(page, "Add a Permission");
  await permission.getByLabel("Name").fill("orders:read");
  await permission.getByRole("button").click();
  await expect(page.getByRole("status")).toHaveText("Saved.");

  await page.locator("#role-name").fill("clerk");
  await page.getByRole("group", { name: "Permissions" }).getByLabel("orders:read").check();
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await expect(page.getByRole("main").getByRole("listitem").filter({ hasText: "clerk" })).toContainText("orders:read");

  // Change it: the Role loses its Permission.
  const role = page.getByRole("main").getByRole("listitem").filter({ hasText: "clerk" });
  await role.getByText("Change settings").click();
  await role.getByLabel("orders:read").uncheck();
  await role.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("status")).toHaveText("Saved.");
  await expect(role.locator(".device-meta")).toBeEmpty();

  await page.goto(`${office}/members/${people.member.members.office}`);
  await page.getByLabel("Give a Role").selectOption({ label: "Role test: clerk" });
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await expect(page.getByRole("button", { name: "Remove clerk" })).toBeVisible();
});

// The other tests of this Tenant go on meanwhile: all their passwords are longer.
test("change the Tenant Policy", async ({ page }) => {
  await page.getByRole("navigation").getByRole("link", { name: "Tenant Policy" }).click();
  await page.getByLabel("Shortest password (characters)").fill("3");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("alert")).toContainText("The policy is not saved.");

  await page.getByLabel("Shortest password (characters)").fill("14");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("status")).toHaveText("The policy is saved.");
  await page.reload();
  await expect(page.getByLabel("Shortest password (characters)")).toHaveValue("14");
});

test("register a Client", async ({ page }) => {
  const secret = await registerApp(page, "Customer desk");
  expect(secret.length).toBeGreaterThan(30);
  await expect(page.getByRole("main")).toContainText("Customer desk");
  await expect(page.getByRole("main")).not.toContainText(secret); // shown once
  await page.goto(`${office}/clients`);
  await expect(page.getByRole("row").filter({ hasText: "Customer desk" })).toContainText("Confidential (server)");
});

test("add a webhook and send it a test event", async ({ page }) => {
  await page.getByRole("navigation").getByRole("link", { name: "Webhooks" }).click();
  await page.getByLabel("URL").fill(webhookURL);
  await page.getByLabel("membership.created").check();
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await expect(page.getByText("Signing secret")).toBeVisible();
  await page.getByRole("link", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Send a test event" }).click();
  await expect(page.getByRole("status")).toHaveText("The test event is on its way. Reload the page to see the result.");

  const delivery = page.getByRole("row").filter({ hasText: "webhook.test" }); // other tests cause events too
  await expect(async () => {
    await page.reload();
    await expect(delivery).toContainText("Delivered", { timeout: 1000 });
  }).toPass({ timeout: 20_000 });
  await expect(delivery).toContainText("200");
});

test("export the audit log", async ({ page }) => {
  await page.getByRole("navigation").getByRole("link", { name: "Audit log" }).click();
  for (const format of ["CSV", "JSON"]) {
    const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: format }).click()]);
    expect(download.suggestedFilename()).toMatch(new RegExp(`\\.${format.toLowerCase()}$`));
    const content = readFileSync(await download.path(), "utf8");
    expect(content).toContain("membership.created");
    if (format === "JSON") expect(JSON.stringify(JSON.parse(content))).toContain("membership.created");
    else expect(content.split("\n")[0]).toMatch(/^\w+(,\w+)+\r?$/); // the names of the columns
  }
});
