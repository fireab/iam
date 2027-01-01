// What deploy/uitest/run.sh started and created for this run.
import { readFileSync } from "node:fs";
import path from "node:path";

export const iamURL = "http://localhost:18180";
export const mailpitURL = "http://localhost:18125";

/** Where the webhooks of the tests go (deploy/uitest/compose.yml). */
export const webhookURL = "http://localhost:8099/webhook";

export const privateDir = process.env.UI_TEST_PRIVATE ?? "";
if (!privateDir) throw new Error("run the browser tests with `make ui-test`");

export type Tenant = { id: string; slug: string; name: string };
export type Client = { id: string; client_id: string; client_secret: string; base_url: string };
export type Person = { email: string; name: string; password: string; members: Record<string, string> };

/** The output of `iam seed --ui-tests` (internal/seed/uitests.go). */
export const seed = JSON.parse(readFileSync(path.join(privateDir, "seed.json"), "utf8")) as {
  tenants: Record<"abay" | "nile" | "lalibela" | "harar" | "axum" | "office" | "studio" | "workshop", Tenant>;
  clients: Record<"shop" | "vault" | "notes", Client>;
  people: Record<
    | "login" | "chooser" | "passkey" | "stepup" | "consent" | "logout" | "password" | "mfa" | "devices"
    | "leaver" | "deleter" | "invited" | "assigned" | "amharic" | "amharic_steps" | "amharic_again" | "amharic_portal"
    | "amharic_admin" | "forged" | "member" | "abay_admin" | "office_admin",
    Person
  >;
};

/** The link that makes the first Platform Admin's passkey; it works once. */
export const setupLink = readFileSync(path.join(privateDir, "setup-link"), "utf8").trim();
