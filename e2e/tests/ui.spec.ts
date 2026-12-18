import { test, expect } from "@playwright/test";
import { readFileSync } from "node:fs";

test.describe("KeyMeld UI", () => {
  test.beforeEach(async ({ page, baseURL }) => {
    const token = readFileSync(process.env.KEYMELD_OPERATOR_TOKEN_FILE!, "utf8").trim();
    const gatewayOrigin = new URL(baseURL!).origin;
    // Only send the operator credential to this gateway. UI styles/scripts
    // can load from third-party origins that must never receive the token.
    await page.route((url) => url.origin === gatewayOrigin, (route) =>
      route.continue({ headers: { ...route.request().headers(), Authorization: `Bearer ${token}` } }),
    );
  });

  test.describe("Dashboard", () => {
    test("loads successfully with self-hosted assets only", async ({ page, baseURL }) => {
      const gatewayOrigin = new URL(baseURL!).origin;
      const thirdPartyRequests: string[] = [];
      page.on("request", (req) => {
        if (new URL(req.url()).origin !== gatewayOrigin) {
          thirdPartyRequests.push(req.url());
        }
      });

      await page.goto("/");

      // Check page title
      await expect(page).toHaveTitle(/KeyMeld/);

      // Check navbar, main landmark, and skip link are present
      await expect(page.locator("nav.navbar")).toBeVisible();
      await expect(page.locator("main#main-content")).toBeVisible();
      await expect(page.locator("a.skip-link")).toHaveAttribute("href", "#main-content");

      // Check main title "KeyMeld Admin" is visible
      await expect(
        page.getByRole("heading", { name: /KeyMeld Admin/i }),
      ).toBeVisible();

      expect(thirdPartyRequests).toEqual([]);
    });

    test("displays stats cards", async ({ page }) => {
      await page.goto("/");

      // Wait for stats to load (they may be loaded via HTMX)
      const statsSection = page.locator("#stats-cards").first();
      await expect(statsSection).toBeVisible({ timeout: 10000 });

      // Check for stat labels - these should be present even with zero values
      await expect(
        page
          .getByText(/Healthy Enclaves|Active Sessions|Total Sessions/i)
          .first(),
      ).toBeVisible();
    });

    test("displays enclaves section", async ({ page }) => {
      await page.goto("/");

      // Check for "Enclave Overview" section on dashboard
      await expect(
        page.getByRole("heading", { name: /Enclave Overview/i }),
      ).toBeVisible();
    });

    test("displays sessions section", async ({ page }) => {
      await page.goto("/");

      // Confidential sessions are distinct from gateway-managed sessions.
      await expect(
        page.getByRole("heading", { name: /Gateway-managed sessions/i }),
      ).toBeVisible();
    });
  });

  test.describe("Sessions Page", () => {
    test("loads successfully", async ({ page }) => {
      await page.goto("/sessions");

      // Check page loads
      await expect(page).toHaveTitle(/KeyMeld/);

      // Check for "All Sessions" heading
      await expect(
        page.getByRole("heading", { name: /All Sessions/i }),
      ).toBeVisible();
    });

    test("displays sessions table or empty state", async ({ page }) => {
      await page.goto("/sessions");

      // Either a table with sessions or an empty state message should be visible
      const hasTable = await page
        .locator("table")
        .isVisible()
        .catch(() => false);
      const hasEmptyState = await page
        .getByText(/No sessions|empty/i)
        .isVisible()
        .catch(() => false);

      expect(hasTable || hasEmptyState).toBeTruthy();
    });
  });

  test.describe("Enclaves Page", () => {
    test("loads successfully", async ({ page }) => {
      await page.goto("/enclaves");

      // Check page loads
      await expect(page).toHaveTitle(/KeyMeld/);

      // Check for enclaves heading - the page has "All Enclaves"
      await expect(
        page.getByRole("heading", { name: /Enclaves/i }).first(),
      ).toBeVisible();
    });

    test("displays enclave cards", async ({ page }) => {
      await page.goto("/enclaves");

      // Wait for enclave data to load
      await page.waitForLoadState("networkidle");

      // Should show enclave information (cards or list items)
      const enclaveContent = page.locator(".card, .enclave-card, .box").first();
      await expect(enclaveContent).toBeVisible({ timeout: 10000 });
    });
  });

  test.describe("Native enclave diagnostics", () => {
    test.use({ javaScriptEnabled: false });
    test("shows confidential observations and opens details without JavaScript", async ({ page }) => {
      await page.goto("/enclaves");
      const card = page.locator(".enclave-card").first();
      await expect(card.getByText("Enclave sessions", { exact: true })).toBeVisible();
      await expect(card.getByText(/confidential responses/)).toBeVisible();
      await card.locator("summary").click();
      await expect(card.locator("details")).toHaveAttribute("open", "");
      await expect(card.getByText("Requests in flight", { exact: true })).toBeVisible();
      await page.setViewportSize({ width: 390, height: 844 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBeTruthy();
    });
  });

  test.describe("Navigation", () => {
    test("navbar links work correctly and keep active state in sync", async ({ page }) => {
      await page.goto("/");
      await expect(page.getByRole("link", { name: /Dashboard/i })).toHaveAttribute("aria-current", "page");

      // Navigate to Sessions
      await page.getByRole("link", { name: /Sessions/i }).click();
      await expect(page).toHaveURL(/\/sessions/);
      await expect(page.getByRole("link", { name: /Sessions/i })).toHaveAttribute("aria-current", "page");

      // Navigate to Enclaves
      await page.getByRole("link", { name: /Enclaves/i }).click();
      await expect(page).toHaveURL(/\/enclaves/);
      await expect(page.getByRole("link", { name: /Enclaves/i })).toHaveAttribute("aria-current", "page");

      // Navigate back to Dashboard
      await page.getByRole("link", { name: /Dashboard/i }).click();
      await expect(page).toHaveURL(/\/$/);
      await expect(page.getByRole("link", { name: /Dashboard/i })).toHaveAttribute("aria-current", "page");
    });

    test("brand link returns to dashboard", async ({ page }) => {
      await page.goto("/sessions");

      // Click the "KeyMeld Admin" title link to go back to dashboard
      await page.getByRole("link", { name: /KeyMeld Admin/i }).click();
      await expect(page).toHaveURL(/\/$/);
    });
  });

  test.describe("Theme Toggle", () => {
    test("theme toggle switches data-theme and aria-pressed", async ({ page }) => {
      await page.goto("/");

      const themeToggle = page.locator("#theme-toggle");
      await expect(themeToggle).toBeVisible();
      const beforeTheme = await page.locator("html").getAttribute("data-theme");
      const expectedAfter = beforeTheme === "dark" ? "light" : "dark";
      await themeToggle.click();
      await expect(page.locator("html")).toHaveAttribute(
        "data-theme",
        expectedAfter,
      );
      await expect(themeToggle).toHaveAttribute(
        "aria-pressed",
        expectedAfter === "dark" ? "true" : "false",
      );
    });
  });

  test.describe("API Docs", () => {
    test("API documentation page loads", async ({ page }) => {
      const response = await page.goto("/api/v1/docs");
      expect(response?.ok()).toBeTruthy();

      // The page embeds the OpenAPI spec for Scalar. Scalar's own script comes
      // from a CDN and keeps the network busy, so don't wait for networkidle.
      const spec = page.locator("script#api-reference");
      await expect(spec).toBeAttached();
      expect(await spec.textContent()).toContain('"openapi"');
    });
  });

  test.describe("Health Check", () => {
    test("health endpoint returns successfully", async ({ request }) => {
      const response = await request.get("/api/v1/health");
      expect(response.ok()).toBeTruthy();
    });

    test("detailed health endpoint returns status info", async ({
      request,
    }) => {
      const response = await request.get("/api/v1/health/detail");
      expect(response.ok()).toBeTruthy();

      const body = await response.json();
      expect(body).toHaveProperty("status");
      expect(body).toHaveProperty("healthy_enclaves");
      expect(body).toHaveProperty("total_enclaves");
    });
  });
});
