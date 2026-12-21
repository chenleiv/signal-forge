import { Page } from '@playwright/test';
import type { Incident } from '../src/app/shared/models/threat.models';
import { expect, test } from './fixtures';

// Case assignment in the drawer (Take, Take over, Release, Assign) and the
// list's All / Mine toggle. Every test starts logged in as the demo admin
// (username "admin", see auth.setup.ts). The server runs in demo mode: the
// changes are simulated in the browser and never sent. The refusal tests
// report demo mode as off (GET /api/config) and answer the PATCH from a
// stub, as in incident-update-failure.e2e.ts; nothing is written on the
// server. /api/stats and the live stream are stubbed too (see stubIncidents).
// Sizes are measured only after the drawer's animations end.

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();

const base = {
  severity: 'high', status: 'open', attack_type: 'BruteForce', source_region: 'NL', event_count: 9,
  created_at: minutesAgo(60), updated_at: minutesAgo(30),
} as const;

const FREE: Incident = { ...base, id: 'INC-5001', title: 'Brute force against the VPN', source_ip: '203.0.113.81', assigned_to: null, mitre_tags: [], notes: [], completed_tasks: [] };
const ANALYSTS: Incident = { ...base, id: 'INC-5002', title: 'Password spraying on the mail gateway', source_ip: '203.0.113.82', assigned_to: 'analyst', mitre_tags: [], notes: [], completed_tasks: [] };
const ADMINS: Incident = { ...base, id: 'INC-5003', title: 'Repeated failed logins on the admin portal', source_ip: '203.0.113.83', assigned_to: 'admin', mitre_tags: [], notes: [], completed_tasks: [] };
const LIST = [FREE, ANALYSTS, ADMINS];

/** Stubs the incident list, and /api/stats, the stream ticket and the stream
 *  socket (as in alerts-expected-owner.e2e.ts), so these tests do not use the
 *  pass's per-IP stats and ticket limits that later tests need. Returns the
 *  incident PATCH requests that reached the network. */
async function stubIncidents(page: Page, list: () => Incident[] = () => LIST): Promise<string[]> {
  await page.route(url => url.pathname === '/api/stats', route =>
    route.request().method() === 'GET'
      ? route.fulfill({ json: { severity_counts: {}, attack_types: {}, events_per_min: [], top_ips: [] } })
      : route.fallback());
  await page.route(url => url.pathname === '/auth/ws-ticket', route =>
    route.request().method() === 'GET' ? route.fulfill({ json: { ticket: 'mock-ticket' } }) : route.fallback());
  await page.routeWebSocket(url => url.pathname === '/ws/threats', ws => {
    ws.onMessage(message => {
      const body = JSON.parse(String(message)) as { type?: unknown };
      if (body.type === 'auth') ws.send(JSON.stringify({ type: 'ready' }));
    });
  });
  const patches: string[] = [];
  await page.route(url => url.pathname.startsWith('/api/incidents/INC-'), route => {
    patches.push(route.request().method());
    return route.fallback();
  });
  await page.route(url => url.pathname === '/api/incidents', route =>
    route.request().method() === 'GET' ? route.fulfill({ json: list() }) : route.fallback());
  return patches;
}

async function demoOff(page: Page) {
  await page.route(url => url.pathname === '/api/config', route =>
    route.request().method() === 'GET' ? route.fulfill({ json: { demo_mode: false } }) : route.fallback());
}

/** The drawer's slide-in and everything inside it, finished. Only finite
 *  animations: the page has infinite ones (live indicators). */
const atRest = (page: Page) =>
  page.evaluate(() => {
    const roots = [...document.querySelectorAll('.drawer-overlay')];
    const els = roots.flatMap(r => [r, ...r.querySelectorAll('*')]);
    return Promise.all(els.flatMap(el => el.getAnimations())
      .filter(a => a.effect?.getComputedTiming().endTime !== Infinity)
      .map(a => a.finished.catch(() => undefined)));
  });

const drawer = (page: Page) => page.locator('.drawer-overlay.open');
const assignment = (page: Page) => drawer(page).getByRole('region', { name: 'Assigned to' });
const row = (page: Page, id: string) => page.locator('.inc-row', { hasText: id });

async function openCase(page: Page, id: string) {
  await page.goto('/incidents');
  await row(page, id).click();
  await expect(drawer(page).locator('.inc-id')).toHaveText(id);
  await atRest(page);
}

test('Take and Release an unassigned case, in the browser only, with focus on the next action', async ({ page }) => {
  const patches = await stubIncidents(page);
  await openCase(page, FREE.id);
  await expect(assignment(page)).toContainText('Unassigned');

  await assignment(page).getByRole('button', { name: `Take case ${FREE.id}` }).click();
  await expect(assignment(page).locator('.assignee-name')).toContainText('(you)');
  const release = assignment(page).getByRole('button', { name: `Release case ${FREE.id}` });
  await expect(release).toBeFocused();
  await expect(row(page, FREE.id).locator('.assignee-cell')).toHaveText(/admin\s*\(you\)/);

  await release.click();
  await expect(assignment(page).locator('.assignee-name')).toHaveText('Unassigned');
  await expect(assignment(page).getByRole('button', { name: `Take case ${FREE.id}` })).toBeFocused();
  expect(patches).toEqual([]);   // simulated, never sent
});

test('Take over and Assign to a named person', async ({ page }) => {
  await stubIncidents(page);
  await openCase(page, ANALYSTS.id);
  const takeOver = assignment(page).getByRole('button', { name: new RegExp(`^Take over case ${ANALYSTS.id} from `) });
  await takeOver.click();
  await expect(assignment(page).locator('.assignee-name')).toContainText('(you)');
  await expect(row(page, ANALYSTS.id).locator('.assignee-cell')).toHaveText(/admin\s*\(you\)/);

  const select = assignment(page).getByLabel('Assign to');
  const assign = assignment(page).getByRole('button', { name: `Assign case ${ANALYSTS.id}` });
  await expect(assign).toHaveAttribute('aria-disabled', 'true');
  await select.selectOption('analyst');
  await expect(assign).not.toHaveAttribute('aria-disabled');
  await assign.click();
  await expect(row(page, ANALYSTS.id).locator('.assignee-cell')).toHaveText('analyst');
  await expect(select).toBeFocused();
});

test('All / Mine filters the list and keeps the counts', async ({ page }) => {
  await stubIncidents(page);
  await page.goto('/incidents');
  const all = page.getByRole('button', { name: /^All 3$/ });
  const mine = page.getByRole('button', { name: /^Mine 1$/ });
  await expect(all).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('.inc-row')).toHaveCount(3);
  await mine.click();
  await expect(mine).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('.inc-row')).toHaveCount(1);
  await expect(page.locator('.inc-row')).toContainText(ADMINS.id);
});

test('a refused Take sends the assignee shown, shows the reason and focuses the section', async ({ page }) => {
  await demoOff(page);
  await stubIncidents(page);
  await page.route(url => url.pathname === `/api/incidents/${FREE.id}`, route =>
    route.request().method() === 'PATCH'
      ? route.fulfill({ status: 409, json: { detail: "This case's assignee changed since you loaded it" } })
      : route.fallback());
  await openCase(page, FREE.id);
  const patch = page.waitForRequest(r => r.method() === 'PATCH' && r.url().endsWith(`/api/incidents/${FREE.id}`));
  await assignment(page).getByRole('button', { name: `Take case ${FREE.id}` }).click();
  expect((await patch).postDataJSON()).toEqual({ assigned_to: 'admin', expected_assignee: null });

  await expect(page.locator('.toast')).toHaveText(`Could not update ${FREE.id}: This case's assignee changed since you loaded it`);
  await expect(assignment(page).getByRole('heading', { name: 'Assigned to' })).toBeFocused();
});

test('a Release on a case that is gone closes the drawer and says so', async ({ page }) => {
  await demoOff(page);
  let gone = false;
  await stubIncidents(page, () => (gone ? [FREE, ANALYSTS] : LIST));
  await page.route(url => url.pathname === `/api/incidents/${ADMINS.id}`, route => {
    if (route.request().method() !== 'PATCH') return route.fallback();
    gone = true;
    return route.fulfill({ status: 404, json: { detail: 'Incident not found' } });
  });
  await openCase(page, ADMINS.id);
  await assignment(page).getByRole('button', { name: `Release case ${ADMINS.id}` }).click();
  await expect(page.locator('.toast')).toHaveText('This case is no longer available; the list was reloaded');
  await expect(drawer(page)).toHaveCount(0);
  await expect(row(page, ADMINS.id)).toHaveCount(0);
  await expect(page.locator('.inc-table')).toBeFocused();
});

test('a rate-limited Take asks to wait and can be retried', async ({ page }) => {
  await demoOff(page);
  await stubIncidents(page);
  await page.route(url => url.pathname === `/api/incidents/${FREE.id}`, route =>
    route.request().method() === 'PATCH'
      ? route.fulfill({ status: 429, headers: { 'Retry-After': '60' }, json: { error: 'Rate limit exceeded: 30 per 1 minute' } })
      : route.fallback());
  await openCase(page, FREE.id);
  const take = assignment(page).getByRole('button', { name: `Take case ${FREE.id}` });
  await take.click();
  await expect(page.locator('.toast')).toHaveText('Too many requests. Wait a moment, then try again.');
  await expect(take).not.toHaveAttribute('aria-disabled');
});

test('assignment controls are 32px, 44px on touch, text at least 12px, and fit the drawer', async ({ page, isMobile }) => {
  await stubIncidents(page);
  await openCase(page, ANALYSTS.id);
  const min = isMobile ? 44 : 32;
  const width = page.viewportSize()!.width;
  const drawerBox = (await drawer(page).boundingBox())!;
  const right = Math.min(width, drawerBox.x + drawerBox.width);

  const controls = await assignment(page).locator('.assign-btn, .assignee-select').all();
  expect(controls.length).toBe(4);   // Take over, Release, the select, Assign
  for (const c of controls) {
    const box = (await c.boundingBox())!;
    expect(box.height).toBeGreaterThanOrEqual(min);
    expect(box.x).toBeGreaterThanOrEqual(drawerBox.x);
    expect(box.x + box.width).toBeLessThanOrEqual(right + 0.5);
    expect(await c.evaluate(e => parseFloat(getComputedStyle(e).fontSize))).toBeGreaterThanOrEqual(12);
  }
  for (const sel of ['.assignment-title', '.assignee-name', '.assign-label', '.meta-label']) {
    const el = drawer(page).locator(sel).first();
    expect(await el.evaluate(e => parseFloat(getComputedStyle(e).fontSize))).toBeGreaterThanOrEqual(12);
  }
  expect(await assignment(page).evaluate(e => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth))
    .toBeLessThanOrEqual(0);
});

test('the All / Mine buttons are 32px, 44px on touch, with 12px text', async ({ page, isMobile }) => {
  await stubIncidents(page);
  await page.goto('/incidents');
  const min = isMobile ? 44 : 32;
  const width = page.viewportSize()!.width;
  for (const b of await page.locator('.view-btn').all()) {
    const box = (await b.boundingBox())!;
    expect(box.height).toBeGreaterThanOrEqual(min);
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(width);
    expect(await b.evaluate(e => parseFloat(getComputedStyle(e).fontSize))).toBeGreaterThanOrEqual(12);
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth))
    .toBeLessThanOrEqual(0);
});
