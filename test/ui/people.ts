// What a person does on the IAM's pages, and what they hold: a mailbox, an
// authenticator app, a passkey.
import { expect, type Page } from "@playwright/test";
import { createHmac } from "node:crypto";
import { iamURL, mailpitURL, type Client, type Person } from "./stack";

/** Starts a sign-in at a Client, also if the browser is signed in there already. */
export async function openApp(page: Page, client: Client) {
  await page.goto(`${client.base_url}/login`);
}

/** Fills in the IAM's sign-in pages: the Identifier, then the password. */
export async function signIn(page: Page, person: Person, password = person.password) {
  await page.getByLabel("Email address, phone number or username").fill(person.email);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText(`Signing in as ${person.email}`)).toBeVisible();
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

/** What the Client knows after a sign-in: the ID token it verified, and userinfo. */
export async function signedInAs(page: Page, client: Client) {
  await expect(page.getByText("Signed in.", { exact: true })).toBeVisible();
  expect(new URL(page.url()).origin).toBe(client.base_url);
  const [userinfo, claims] = await Promise.all(["#userinfo", "#claims"].map((at) => page.locator(at).innerText()));
  return { ...JSON.parse(userinfo!), ...JSON.parse(claims!) } as Record<string, unknown>;
}

/** The form with this button: some pages have several with the same fields. */
export function formWith(page: Page, button: string) {
  return page.locator("form").filter({ has: page.getByRole("button", { name: button, exact: true }) });
}

/** Fills in and sends the sign-in page of the account portal. */
export async function signInToPortal(page: Page, person: Person, password = person.password) {
  await page.getByLabel("Email address, phone number or username").fill(person.email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

/** Signs in to the account portal and shows one of its pages. */
export async function openPortal(page: Page, person: Person, section = "", password = person.password) {
  await page.goto("/account/sign-in");
  await signInToPortal(page, person, password);
  await expect(page.getByRole("heading", { level: 1, name: "Profile" })).toBeVisible();
  if (section) await page.getByRole("navigation").getByRole("link", { name: section }).click();
}

/** The link of the Invitation sent to this address. */
export const invitationLink = (email: string) => findInMail(email, new RegExp(`${iamURL}/invite/\\S+`));

/** The one-time code sent to this address; a text message goes to <digits>@sms.invalid. */
export const codeFromMail = (to: string) => findInMail(to, /\b[0-9]{6,8}\b/);

/** The newest text of this pattern in a message to this address. */
async function findInMail(to: string, pattern: RegExp) {
  let text = "";
  await expect(async () => {
    const found = await fetch(`${mailpitURL}/api/v1/search?query=${encodeURIComponent(`to:"${to}"`)}`);
    const { messages } = (await found.json()) as { messages: { ID: string }[] };
    for (const m of messages) {
      const message = await fetch(`${mailpitURL}/api/v1/message/${m.ID}`);
      text = ((await message.json()) as { Text: string }).Text.match(pattern)?.[0] ?? "";
      if (text) return;
    }
    throw new Error(`no message to ${to} with ${pattern}`);
  }).toPass({ timeout: 20_000 });
  return text;
}

/** An authenticator app (TOTP, RFC 6238) for one key. */
export class AuthenticatorApp {
  private last = 0;

  constructor(private readonly key: string) {}

  /** A code that was not used yet: the IAM takes each 30 second step once, and the next one a little early. */
  async code() {
    const now = () => Math.floor(Date.now() / 30_000);
    const step = Math.max(this.last + 1, now());
    while (step > now() + 1) await new Promise((done) => setTimeout(done, 250));
    this.last = step;
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(step));
    const mac = createHmac("sha1", base32(this.key)).update(counter).digest();
    const at = mac[mac.length - 1]! & 15;
    return String((mac.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, "0");
  }
}

function base32(key: string) {
  const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...key.replace(/[\s=]/g, "").toUpperCase()].map((c) => letters.indexOf(c).toString(2).padStart(5, "0")).join("");
  return Buffer.from((bits.match(/.{8}/g) ?? []).map((b) => parseInt(b, 2)));
}

/** Reads the key an enrollment page shows, as one types it into the app. */
export async function scan(page: Page) {
  return new AuthenticatorApp(await page.locator("code.secret").innerText());
}

/** Gives the browser a passkey device that says yes, with PIN or fingerprint. */
export async function addPasskeyDevice(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true,
    },
  });
}
