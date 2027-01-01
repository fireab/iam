import { defineConfig, devices } from "@playwright/test";
import path from "node:path";
import { iamURL, privateDir, seed } from "./stack";

const results = path.resolve(__dirname, "../../deploy/uitest/results");

export default defineConfig({
  testDir: "tests",
  outputDir: path.join(results, "artifacts"),
  fullyParallel: true,
  workers: 4,
  // A test that passes only the second time hides a fault, in the test or in
  // the product.
  retries: 0,
  forbidOnly: !!process.env.CI,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [
    ["list"],
    ["junit", { outputFile: path.join(results, "junit.xml") }],
    ["html", { outputFolder: path.join(results, "report"), open: "never" }],
  ],
  use: {
    ...devices["Desktop Chrome"],
    baseURL: iamURL,
    locale: "en-US",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  // The applications people sign in to: examples/samplerp, once per Client.
  webServer: Object.values(seed.clients).map((c) => ({
    command: path.join(privateDir, "sample-rp"),
    url: c.base_url,
    env: {
      SAMPLE_RP_ISSUER: iamURL,
      SAMPLE_RP_ADDR: `127.0.0.1:${new URL(c.base_url).port}`,
      SAMPLE_RP_BASE_URL: c.base_url,
      SAMPLE_RP_CLIENT_ID: c.client_id,
      SAMPLE_RP_CLIENT_SECRET: c.client_secret,
    },
  })),
});
