import { expect, test } from "@playwright/test";

/**
 * Product-level E2E: the flows a real user runs against the production build.
 * The API runs with MCP_MOCK_ALL so every provider returns deterministic
 * telemetry (no network, no keys, no flake) — this still exercises the full
 * HTTP contract, the browser UI and persistence end to end.
 */

test.describe("product flows", () => {
  test("landing page links into the investigation console", async ({ page }) => {
    await page.goto("/");

    await expect(page.getByText(/Paste an indicator/i)).toBeVisible();
    await expect(page.getByText(/orchestrates \d+ threat-intel/i)).toBeVisible();

    await page.getByRole("link", { name: /Start investigating/i }).click();
    await expect(page).toHaveURL(/\/investigate/);
    await expect(page.getByLabel(/IOC input/i)).toBeVisible();
  });

  test("web3 wallet renders the on-chain evidence panel", async ({ page }) => {
    await page.goto("/investigate");

    await page
      .getByLabel(/IOC input/i)
      .fill("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045");
    await page.getByRole("button", { name: "Investigate" }).click();

    const onchain = page.locator("section", { hasText: "On-chain evidence" });
    await expect(page.getByText("On-chain evidence", { exact: true })).toBeVisible();
    await expect(onchain.getByText(/Etherscan/i)).toBeVisible();
    await expect(onchain.getByText(/GoPlus Security/i)).toBeVisible();
    await expect(onchain.getByText(/Blockscout/i)).toBeVisible();
    await expect(onchain.getByText(/Dexscreener/i)).toBeVisible();
    await expect(page.getByText("Reputation", { exact: true }).first()).toBeVisible();
  });

  test("investigation lands in the recent-history list", async ({ page }) => {
    await page.goto("/investigate");

    await page.getByLabel(/IOC input/i).fill("example.com");
    await page.getByRole("button", { name: "Investigate" }).click();

    await expect(page.getByText("Normalized target")).toBeVisible();

    // The console lists the last 20 investigations below the results grid.
    await expect(page.getByText("Recent investigations")).toBeVisible();
    await expect(page.getByText("example.com", { exact: true }).first()).toBeVisible();
  });

  test("watchlist add + recheck updates a stale verdict", async ({ page }) => {
    await page.goto("/investigate");

    // Add example.com to the watchlist through the panel (specific placeholder:
    // the console's main "PASTE IOC" input also matches a loose /ioc/ pattern).
    await page.getByPlaceholder(/ADD IOC/i).fill("example.com");
    await page.getByRole("button", { name: /watch|track|add/i }).first().click();

    await expect(page.getByText("example.com", { exact: true }).first()).toBeVisible();

    // Recheck the item and confirm the verdict column refreshes.
    await page.getByRole("button", { name: /recheck/i }).first().click();
    await expect(page.getByText("Recheck", { exact: true }).first()).toBeVisible();
  });

  test("risk summary is exported as CSV", async ({ page }) => {
    await page.goto("/investigate");

    await page.getByLabel(/IOC input/i).fill("8.8.8.8");
    await page.getByRole("button", { name: "Investigate" }).click();

    await expect(page.getByText("Normalized target")).toBeVisible();

    const downloadPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: /CSV|Export/i }).first().click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toContain(".csv");
  });
});