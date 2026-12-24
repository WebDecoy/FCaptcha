import { test, expect } from '../fixtures';

const TEST_URL = 'http://localhost:3000/__playwright_globals__';

const PAGE = `<!doctype html><html><body>
  <script src="http://localhost:3000/fcaptcha.js"></script>
</body></html>`;

async function playwrightSignals(page: any): Promise<string[]> {
  await page.route(TEST_URL, (route: any) => route.fulfill({
    status: 200,
    contentType: 'text/html; charset=utf-8',
    body: PAGE,
  }));
  await page.goto(TEST_URL);
  await page.waitForFunction(() => (window as any).FCaptcha !== undefined);
  const found = await page.evaluate(() =>
    (window as any).FCaptcha.getSignals().environmental.playwright
  );
  expect(found).toBeDefined();
  return found.signals || [];
}

test('a function exposed by Playwright is reported', async ({ page }) => {
  await page.exposeFunction('exposed', () => 1);
  expect(await playwrightSignals(page)).toContain('playwright_globals');
});

test('the Playwright clock is reported', async ({ page }) => {
  await page.clock.install();
  expect(await playwrightSignals(page)).toContain('playwright_globals');
});

test('a web app global that only starts with __pw is not Playwright', async ({ page }) => {
  await page.addInitScript(() => {
    (window as any).__pwaInstall = () => {};
    (window as any).__pwa = {};
    (window as any).__pwd = '';
  });
  expect(await playwrightSignals(page)).not.toContain('playwright_globals');
});
