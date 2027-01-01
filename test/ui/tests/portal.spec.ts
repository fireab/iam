import { expect, test } from "@playwright/test";
import { openPortal, scan } from "../people";
import { seed } from "../stack";

const { people, tenants } = seed;

test("change the password", async ({ page, browser }) => {
  const changed = "a brand new password for Paulos";
  const other = await (await browser.newContext()).newPage();
  await openPortal(other, people.password);

  await openPortal(page, people.password, "Password and security");
  await page.getByLabel("Current password").fill(people.password.password);
  await page.getByLabel("New password", { exact: true }).fill(changed);
  await page.getByLabel("Repeat the new password").fill(changed);
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(page.getByRole("status")).toHaveText("Your password is changed. Your other devices are signed out.");

  await other.goto("/account/security");
  await expect(other.getByLabel("Email address, phone number or username")).toBeVisible();
  await other.getByLabel("Email address, phone number or username").fill(people.password.email);
  await other.getByLabel("Password").fill(people.password.password);
  await other.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(other.getByRole("alert")).toHaveText("The sign-in details or password are incorrect.");
  await openPortal(other, people.password, "", changed);
});

test("add an authenticator app, which is then asked for", async ({ page, browser }) => {
  await openPortal(page, people.mfa, "Password and security");
  await page.getByRole("button", { name: "Add an authenticator app" }).click();
  const app = await scan(page);
  await page.getByLabel("Code", { exact: true }).fill(await app.code());
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page.getByRole("listitem")).not.toHaveCount(0); // the recovery codes
  await page.getByRole("link", { name: "I saved them, continue" }).click();
  await expect(page.getByText("Codes you have not used:")).toBeVisible();

  // Another browser, with the password only, cannot change anything.
  const other = await (await browser.newContext()).newPage();
  await openPortal(other, people.mfa, "Password and security");
  await expect(other.getByRole("button", { name: "Remove" })).toHaveCount(0);
  await other.getByRole("link", { name: "Confirm that it is you" }).click();
  await other.getByLabel("Code", { exact: true }).fill(await app.code());
  await other.getByRole("button", { name: "Verify" }).first().click();
  await expect(other.getByRole("status")).toHaveText("Thank you. You can make changes now.");
  await expect(other.getByRole("button", { name: "Remove" })).toBeVisible();
});

test("sign out another device", async ({ page, browser }) => {
  const other = await (await browser.newContext()).newPage();
  await openPortal(other, people.devices);

  await openPortal(page, people.devices, "Devices");
  const devices = page.getByRole("main").getByRole("listitem");
  await expect(devices).toHaveCount(2);
  await devices.filter({ hasNotText: "· this device" }).getByRole("button", { name: "Sign out this device" }).click();
  await expect(page.getByRole("status")).toHaveText("That device is signed out.");
  await expect(devices).toHaveCount(1);

  await other.reload();
  await expect(other.getByLabel("Email address, phone number or username")).toBeVisible();
});

test("leave a Tenant", async ({ page }) => {
  await openPortal(page, people.leaver, "Organizations");
  const memberships = page.getByRole("main").getByRole("listitem");
  await expect(memberships).toHaveCount(2);
  await memberships.filter({ hasText: tenants.nile.name }).getByText("Leave", { exact: true }).first().click();
  await page.getByRole("button", { name: `Leave ${tenants.nile.name}` }).click();
  await expect(page.getByRole("status")).toHaveText("You left the organization.");
  await expect(memberships).toHaveCount(1);
  await expect(memberships).toContainText(tenants.abay.name);
});

test("accept an Invitation (F8)", async ({ page, browser }) => {
  const admin = await (await browser.newContext()).newPage();
  await openPortal(admin, people.office_admin);
  await admin.goto(`/console/t/${tenants.office.slug}/invitations`);
  await admin.getByLabel("Email address or phone number").fill(people.invited.email);
  await admin.getByRole("button", { name: "Send the invitation" }).click();
  await expect(admin.getByRole("status")).toHaveText("The person is invited.");

  await openPortal(page, people.invited, "Organizations");
  await expect(page.getByText("Invited", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: `Accept ${tenants.office.name}` }).click();
  await expect(page.getByRole("status")).toHaveText("You joined the organization.");
  await expect(page.getByText("Member", { exact: true })).toBeVisible();
});

test("delete the Account, and keep it after all (F15)", async ({ page }) => {
  await openPortal(page, people.deleter);
  await page.getByRole("link", { name: "Delete your account" }).click();
  await page.getByRole("button", { name: "Delete your account" }).click();
  await expect(page.getByRole("heading", { name: "Your account will be deleted" })).toBeVisible();

  await page.goto("/account/sign-in");
  await page.getByLabel("Email address, phone number or username").fill(people.deleter.email);
  await page.getByLabel("Password").fill(people.deleter.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Keep your account?" })).toBeVisible();
  await page.getByRole("button", { name: "Keep my account" }).click();
  await expect(page.getByText("Your account is kept. Sign in to continue.")).toBeVisible();
  await openPortal(page, people.deleter, "Organizations");
  await expect(page.getByText("You do not belong to any organization.")).toBeVisible();
});
