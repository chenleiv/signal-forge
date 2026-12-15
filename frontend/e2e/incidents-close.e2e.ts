import { Page } from '@playwright/test';
import type { Incident } from '../src/app/shared/models/threat.models';
import { expect, test } from './fixtures';

// Close a case with a verdict and a summary, in the shared Close dialog.
// Every test starts logged in as the demo admin (username "admin", see
// auth.setup.ts). The server runs in demo mode: the close is simulated in
// the browser and never sent, and a reload clears it. The refusal test
// reports demo mode as off (GET /api/config) and answers the PATCH from a
// stub, as in incident-update-failure.e2e.ts; nothing is written on the
// server. Only GET /api/incidents (and /api/config there) is stubbed.
// Sizes are measured only after the drawer's slide-in and the dialog's
// animations end, with exact thresholds.

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();

const OPEN_CASE: Incident = {
  id: 'INC-4001', title: 'SQL injection against the customer portal', severity: 'critical',
  status: 'investigating', attack_type: 'SQLi', source_ip: '203.0.113.71',
  source_region: 'NL', event_count: 18, assigned_to: 'admin',
  created_at: minutesAgo(90), updated_at: minutesAgo(20),
  mitre_tags: ['T1190'], notes: [], completed_tasks: [],
};

const CLOSED_CASE: Incident = {
  id: 'INC-4002', title: 'Port scan from a known research scanner', severity: 'low',
  status: 'closed', attack_type: 'PortScan', source_ip: '203.0.113.72',
  source_region: 'US', event_count: 4, assigned_to: 'admin',
  created_at: minutesAgo(300), updated_at: minutesAgo(200),
  mitre_tags: [], notes: [], completed_tasks: [],
  verdict: 'benign',
  summary: 'Scheduled scan by the external research project; no follow-up traffic and no access attempts.',
  closed_by: 'admin', closed_at: minutesAgo(200),
};

const OLD_CLOSED_CASE: Incident = {
  ...CLOSED_CASE, id: 'INC-4003', title: 'Closed before verdicts were recorded', source_ip: '203.0.113.73',
  verdict: null, summary: null, closed_by: null, closed_at: null,
};

const LONG_SUMMARY = `${'Confirmed exploitation attempt; WAF rule added and the endpoint patched. '.repeat(3)}Owner notified.`
  .slice(0, 280);

/** Returns the incident PATCH requests that reached the network. */
async function stubIncidents(page: Page, list: Incident[] = [OPEN_CASE, CLOSED_CASE, OLD_CLOSED_CASE]): Promise<string[]> {
  const patches: string[] = [];
  await page.route(url => url.pathname.startsWith('/api/incidents/INC-'), route => {
    patches.push(route.request().method());
    return route.fallback();
  });
  await page.route(url => url.pathname === '/api/incidents', route =>
    route.request().method() === 'GET' ? route.fulfill({ json: list }) : route.fallback());
  return patches;
}

/** The drawer's slide-in, the dialog and everything inside both, finished.
 *  Only finite animations: the page has infinite ones (live indicators). */
const atRest = (page: Page) =>
  page.evaluate(() => {
    const roots = [...document.querySelectorAll('.drawer-overlay, app-close-alert-dialog')];
    const els = roots.flatMap(r => [r, ...r.querySelectorAll('*')]);
    return Promise.all(els.flatMap(el => el.getAnimations())
      .filter(a => a.effect?.getComputedTiming().endTime !== Infinity)
      .map(a => a.finished.catch(() => undefined)));
  });

async function openCase(page: Page, id: string) {
  await page.goto('/incidents');
  await page.locator('.inc-row', { hasText: id }).click();
  await expect(page.locator('.drawer-overlay.open .inc-id')).toHaveText(id);
  await atRest(page);
}

const drawer = (page: Page) => page.locator('.drawer-overlay.open');
const closedButton = (page: Page) => drawer(page).locator('.status-btn', { hasText: /^\s*closed\s*$/ });
const dialog = (page: Page) => page.getByRole('dialog', { name: 'Close case' });

async function openDialog(page: Page) {
  await closedButton(page).click();
  await expect(dialog(page)).toBeVisible();
  await atRest(page);
}

test('closing a case asks for a verdict, then shows it on the case, in the browser only', async ({ page }) => {
  const patches = await stubIncidents(page);
  await openCase(page, OPEN_CASE.id);
  await openDialog(page);
  const d = dialog(page);
  await expect(d).toHaveAttribute('aria-modal', 'true');
  await expect(d).toContainText(`${OPEN_CASE.id} · ${OPEN_CASE.title}`);
  await expect(d.getByRole('radio', { name: 'True positive' })).toBeFocused();

  await d.getByRole('button', { name: 'Close case' }).click();
  await expect(d.getByRole('alert')).toHaveText('Choose a verdict');
  await d.getByRole('radio', { name: 'True positive' }).check();
  await d.getByRole('textbox', { name: /Summary/ }).fill('Confirmed SQLi; WAF rule added');
  await d.getByRole('button', { name: 'Close case' }).click();

  await expect(d).toHaveCount(0);
  await expect(closedButton(page)).toBeFocused();
  await expect(closedButton(page)).toHaveClass(/active/);
  const resolution = drawer(page).getByRole('region', { name: 'Resolution' });
  await expect(resolution.locator('.verdict-badge')).toHaveText('True positive');
  await expect(resolution.locator('.resolution-summary')).toHaveText('Confirmed SQLi; WAF rule added');
  await expect(resolution).toContainText('Closed by');
  // The close and its "Last updated" share a time, so either may be listed first.
  await expect(drawer(page).locator('.tl-label', { hasText: 'Closed as True positive by' })).toHaveCount(1);
  await expect(page.locator('.inc-row', { hasText: OPEN_CASE.id }).locator('.row-verdict')).toHaveText('True positive');
  expect(patches).toEqual([]);   // simulated, never sent

  await page.reload();
  await expect(page.locator('.inc-row', { hasText: OPEN_CASE.id })).toContainText('investigating');   // cleared
});

test('Escape cancels and returns focus; a reopen keeps the old verdict as a note', async ({ page }) => {
  await stubIncidents(page);
  await openCase(page, OPEN_CASE.id);
  await openDialog(page);
  await page.keyboard.press('Escape');
  await expect(dialog(page)).toHaveCount(0);
  await expect(closedButton(page)).toBeFocused();

  await openCase(page, CLOSED_CASE.id);   // the open drawer's backdrop covers the list
  await drawer(page).locator('.status-btn', { hasText: /^\s*open\s*$/ }).click();
  await expect(drawer(page).getByRole('region', { name: 'Resolution' })).toHaveCount(0);
  await expect(drawer(page).locator('.note-text').first())
    .toHaveText(new RegExp(`^Reopened\\. Previous verdict: Benign\\. Closed by admin at .+\\. Summary: Scheduled scan`));
});

test('a refused close closes the dialog, shows the reason and returns focus', async ({ page }) => {
  await page.route(url => url.pathname === '/api/config', route =>
    route.request().method() === 'GET' ? route.fulfill({ json: { demo_mode: false } }) : route.fallback());
  await stubIncidents(page);
  await page.route(url => url.pathname === `/api/incidents/${OPEN_CASE.id}`, route =>
    route.request().method() === 'PATCH'
      ? route.fulfill({ status: 409, json: { detail: "This case's status changed since you loaded it" } })
      : route.fallback());
  await openCase(page, OPEN_CASE.id);
  await openDialog(page);
  await dialog(page).getByRole('radio', { name: 'False positive' }).check();
  const patch = page.waitForRequest(r => r.method() === 'PATCH' && r.url().endsWith(`/api/incidents/${OPEN_CASE.id}`));
  await dialog(page).getByRole('button', { name: 'Close case' }).click();
  const body = (await patch).postDataJSON();
  expect(body).toEqual({ status: 'closed', verdict: 'false_positive', summary: null, expected_status: 'investigating' });

  await expect(dialog(page)).toHaveCount(0);
  await expect(page.locator('.toast')).toHaveText("This case's status changed since you loaded it");
  await expect(closedButton(page)).toBeFocused();
});

test('a failed close keeps the dialog and the summary for a retry', async ({ page }) => {
  await page.route(url => url.pathname === '/api/config', route =>
    route.request().method() === 'GET' ? route.fulfill({ json: { demo_mode: false } }) : route.fallback());
  await stubIncidents(page);
  await page.route(url => url.pathname === `/api/incidents/${OPEN_CASE.id}`, route =>
    route.request().method() === 'PATCH'
      ? route.fulfill({ status: 429, headers: { 'Retry-After': '60' }, json: { error: 'Rate limit exceeded: 30 per 1 minute' } })
      : route.fallback());
  await openCase(page, OPEN_CASE.id);
  await openDialog(page);
  await dialog(page).getByRole('radio', { name: 'Benign' }).check();
  await dialog(page).getByRole('textbox', { name: /Summary/ }).fill('Internal test');
  await dialog(page).getByRole('button', { name: 'Close case' }).click();
  await expect(dialog(page).getByRole('alert')).toHaveText('Too many requests. Wait a moment, then try again.');
  await expect(dialog(page).getByRole('textbox', { name: /Summary/ })).toHaveValue('Internal test');
});

test('status buttons have 12px text, are 32px tall (44px on touch) and fit the drawer', async ({ page, isMobile }) => {
  await stubIncidents(page);
  await openCase(page, OPEN_CASE.id);
  const min = isMobile ? 44 : 32;
  const width = page.viewportSize()!.width;
  const drawerBox = (await drawer(page).boundingBox())!;
  const right = Math.min(width, drawerBox.x + drawerBox.width);

  const buttons = await drawer(page).locator('.status-btn').all();
  expect(buttons.length).toBe(4);
  for (const b of buttons) {
    const box = (await b.boundingBox())!;
    expect(box.height).toBeGreaterThanOrEqual(min);
    expect(box.x).toBeGreaterThanOrEqual(drawerBox.x);
    expect(box.x + box.width).toBeLessThanOrEqual(right + 0.5);
    expect(await b.evaluate(e => parseFloat(getComputedStyle(e).fontSize))).toBeGreaterThanOrEqual(12);
    // The label is not cut: no text wider than its button.
    expect(await b.evaluate(e => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(0);
  }
  expect(await drawer(page).locator('.status-bar').evaluate(e => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth))
    .toBeLessThanOrEqual(0);
});

test('dialog controls are 32px, 44px on touch; the resolution fits and its text is at least 12px', async ({ page, isMobile }) => {
  const long = { ...CLOSED_CASE, summary: LONG_SUMMARY };
  await stubIncidents(page, [OPEN_CASE, long, OLD_CLOSED_CASE]);
  const min = isMobile ? 44 : 32;
  const width = page.viewportSize()!.width;

  await openCase(page, OPEN_CASE.id);
  await openDialog(page);
  const d = dialog(page);
  const dialogBox = (await d.boundingBox())!;
  expect(dialogBox.x).toBeGreaterThanOrEqual(0);
  expect(dialogBox.x + dialogBox.width).toBeLessThanOrEqual(width);
  const targets = [
    ...await d.locator('.verdict-option').all(),
    d.getByRole('button', { name: 'Cancel' }),
    d.getByRole('button', { name: 'Close case' }),
  ];
  expect(targets.length).toBe(5);
  for (const t of targets) {
    const b = (await t.boundingBox())!;
    expect(b.height).toBeGreaterThanOrEqual(min);
    expect(b.x).toBeGreaterThanOrEqual(0);
    expect(b.x + b.width).toBeLessThanOrEqual(width);
  }
  // The dialog is above the drawer, not inside it.
  expect(await page.locator('.drawer-overlay app-close-alert-dialog').count()).toBe(0);
  await page.keyboard.press('Escape');

  await openCase(page, CLOSED_CASE.id);
  const resolution = drawer(page).getByRole('region', { name: 'Resolution' });
  const drawerBox = (await drawer(page).boundingBox())!;
  for (const sel of ['.verdict-badge', '.resolution-meta', '.resolution-summary']) {
    const el = resolution.locator(sel).first();
    const b = (await el.boundingBox())!;
    expect(b.x).toBeGreaterThanOrEqual(drawerBox.x);
    expect(b.x + b.width).toBeLessThanOrEqual(Math.min(width, drawerBox.x + drawerBox.width) + 0.5);
    const size = await el.evaluate(e => parseFloat(getComputedStyle(e).fontSize));
    expect(size).toBeGreaterThanOrEqual(12);
    expect(await el.evaluate(e => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(0);
  }
  const summarySize = await resolution.locator('.resolution-summary').evaluate(e => parseFloat(getComputedStyle(e).fontSize));
  expect(summarySize).toBe(13);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth))
    .toBeLessThanOrEqual(0);

  // The list badge is readable too.
  const badge = page.locator('.inc-row', { hasText: CLOSED_CASE.id }).locator('.row-verdict');
  await expect(badge).toHaveText('Benign');
  expect(await badge.evaluate(e => parseFloat(getComputedStyle(e).fontSize))).toBeGreaterThanOrEqual(12);
  await expect(page.locator('.inc-row', { hasText: OLD_CLOSED_CASE.id }).locator('.row-verdict')).toHaveText('No verdict');
});
