import { Locator, Page } from '@playwright/test';
import type { AlertSummaryMetrics, ThreatAlert } from '../src/app/shared/models/threat.models';
import { expect, test } from './fixtures';

// Alert rows open in place. Runs on phone, tablet and desktop: sizes and
// no sideways scroll, keyboard use, a poll while a row is open, and a Take
// refused at the cap of 100 taken alerts while a row is open.
//
// Logged in as the demo admin; the server runs in demo mode, so Take is
// decided in the browser by the simulator, which mirrors the server's rules
// (including the cap) from the alerts it has read. The alerts list, the
// summary, /api/stats, the stream ticket and the stream socket are stubbed
// (as in alerts-take.e2e.ts). Boxes are read only after the row's own
// animations end (see "measures at rest" in docs/DECISIONS.md).

/** threats.service.ts ALERTS_INTERVAL_MS: the alerts poll. */
const ALERTS_INTERVAL_MS = 15_000;
const INVESTIGATION_FULL = '100 alerts are under investigation; close some before taking more';

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();

const alert = (id: string, message: string, age: number, extra: Partial<ThreatAlert> = {}): ThreatAlert => ({
  id, source: 'behavioral', detection_source: 'behavioral_detection',
  type: 'BruteForce', severity: 'high', ip: '203.0.113.34',
  country: 'Russia', country_code: 'RU',
  // Long and unbroken on purpose: it must wrap inside the row on a phone.
  affected_asset: 'vpn-gateway-frankfurt-primary-cluster-node-01.internal.example',
  mitre_technique: 'T1110', confidence_score: 80, risk_score: 70,
  message, status: 'new', created_at: minutesAgo(age),
  acknowledged_at: null, owner: null, taken_at: null,
  risk_factors: {
    geo:             { value: 70, weight: 0.2, simulated: true },
    recent_activity: { value: 60, weight: 0.3, simulated: false },
    reputation:      { value: 90, weight: 0.2, simulated: true },
    asset:           { value: 50, weight: 0.15, simulated: true },
    confidence:      { value: 80, weight: 0.15, simulated: true },
  },
  event_timeline: [],
  ...extra,
});

/** Five alerts, newest first. */
const BASE: ThreatAlert[] = [1, 2, 3, 4, 5].map(i => alert(`ALR-960${i}`, `Queued alert ${i}`, 10 + i));
/** Three newer alerts a later poll adds on top. */
const NEWER: ThreatAlert[] = [1, 2, 3].map(i => alert(`ALR-970${i}`, `Newer alert ${i}`, 4 - i));

const SUMMARY: AlertSummaryMetrics = {
  active_threats: 5, critical_alerts: 0, mttr_min: null, top_attack_type: 'BruteForce', blocked_indicators: 0,
};

async function stubPage(page: Page, list: () => ThreatAlert[]) {
  await page.route(url => url.pathname === '/api/alerts', route => {
    if (route.request().method() !== 'GET') return route.fallback();
    const all = new URL(route.request().url()).searchParams.get('include_dismissed') === 'true';
    return route.fulfill({ json: all ? list() : list().filter(a => a.status !== 'dismissed') });
  });
  await page.route(url => url.pathname === '/api/alerts/summary', route =>
    route.request().method() === 'GET' ? route.fulfill({ json: SUMMARY }) : route.fallback());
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
}

const cardsAtRest = (page: Page) =>
  page.locator('.alert-card:not(.sk-card)').evaluateAll(cards =>
    Promise.all(cards.flatMap(c => c.getAnimations().map(a => a.finished.catch(() => undefined)))));

/** Every animation and transition inside the row (the fade, the chevron). */
const rowAtRest = (row: Locator) =>
  row.evaluate(el => Promise.all(el.getAnimations({ subtree: true }).map(a => a.finished.catch(() => undefined))));

async function openAlerts(page: Page, list: () => ThreatAlert[]) {
  await stubPage(page, list);
  await page.goto('/alerts');
  await page.locator('.alert-card:not(.sk-card)').first().waitFor();
  await cardsAtRest(page);
}

const rowFor = (page: Page, message: string) =>
  page.locator('.alert-card:not(.sk-card)', { has: page.locator('.alert-message', { hasText: message }) });
const toggleOf = (row: Locator) => row.locator('.row-toggle');
const detailsOf = (row: Locator) => row.getByRole('region');

const isPlainAlertsGet = (url: string) => {
  const u = new URL(url);
  return u.pathname === '/api/alerts' && !u.searchParams.has('include_dismissed');
};

test('an open row fits the screen, with 32px targets on desktop and 44px on touch', async ({ page, isMobile }) => {
  await openAlerts(page, () => BASE);
  const row = rowFor(page, 'Queued alert 1');
  await toggleOf(row).click();
  await expect(detailsOf(row)).toBeVisible();
  await rowAtRest(row);

  const min = isMobile ? 44 : 32;
  const width = page.viewportSize()!.width;
  const toggle = (await toggleOf(row).boundingBox())!;
  expect(toggle.width).toBeGreaterThanOrEqual(min);
  expect(toggle.height).toBeGreaterThanOrEqual(min);

  const buttons = await detailsOf(row).getByRole('button').all();
  expect(buttons.length).toBe(4);   // Create Case, Investigate IP, Hunt IP, Full details
  for (const b of buttons) {
    const box = (await b.boundingBox())!;
    expect(box.height).toBeGreaterThanOrEqual(min);
    expect(box.x + box.width).toBeLessThanOrEqual(width + 0.5);
  }

  // Nothing scrolls sideways: not the page, not the row.
  expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0);
  expect(await row.evaluate(el => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
  const card = (await row.boundingBox())!;
  for (const dd of await detailsOf(row).locator('dd').all()) {
    const box = (await dd.boundingBox())!;
    expect(box.x + box.width).toBeLessThanOrEqual(card.x + card.width + 0.5);
  }

  const size = (l: Locator) => l.evaluate(el => parseFloat(getComputedStyle(el).fontSize));
  expect(await size(detailsOf(row).locator('dd').first())).toBeGreaterThanOrEqual(13);
  expect(await size(detailsOf(row).locator('dt').first())).toBeGreaterThanOrEqual(12);
  expect(await size(detailsOf(row).locator('.factor').first())).toBeGreaterThanOrEqual(12);
});

test('keyboard: Enter and Space toggle the row, Escape closes it and keeps focus on the toggle', async ({ page }) => {
  await openAlerts(page, () => BASE);
  const row = rowFor(page, 'Queued alert 2');
  const toggle = toggleOf(row);
  await expect(toggle).toHaveAccessibleName('Details: BruteForce from 203.0.113.34');
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await toggle.focus();

  await page.keyboard.press('Enter');
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  await expect(detailsOf(row)).toBeVisible();
  await expect(detailsOf(row)).toHaveAttribute('id', (await toggle.getAttribute('aria-controls'))!);

  await page.keyboard.press('Space');
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(detailsOf(row)).toBeHidden();

  // Open again, move into the details, then Escape.
  await page.keyboard.press('Enter');
  await detailsOf(row).getByRole('button', { name: /^Full details/ }).focus();
  await page.keyboard.press('Escape');
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(toggle).toBeFocused();
});

test('a poll that adds alerts above an open row keeps it open and in place', async ({ page }) => {
  test.setTimeout(ALERTS_INTERVAL_MS + 30_000);   // waits for one alerts poll
  let list = BASE;
  await openAlerts(page, () => list);
  const row = rowFor(page, 'Queued alert 2');
  await toggleOf(row).click();
  await expect(detailsOf(row)).toBeVisible();
  await rowAtRest(row);
  const before = (await row.boundingBox())!;

  list = [...NEWER, ...BASE];
  await page.waitForResponse(r => isPlainAlertsGet(r.url()), { timeout: ALERTS_INTERVAL_MS + 5_000 });
  await expect(rowFor(page, 'Newer alert 1')).toHaveCount(1);
  await cardsAtRest(page);

  await expect(toggleOf(row)).toHaveAttribute('aria-expanded', 'true');
  await expect(detailsOf(row)).toBeVisible();
  const after = (await row.boundingBox())!;
  expect(Math.abs(after.y - before.y)).toBeLessThan(1);
});

test('a Take refused at the cap of 100 taken alerts shows the reason and keeps the open row open', async ({ page }) => {
  const taken = Array.from({ length: 100 }, (_, i) =>
    alert(`ALR-8${String(i).padStart(3, '0')}`, `Taken alert ${i}`, 20 + i,
      { status: 'acknowledged', owner: 'analyst', acknowledged_at: minutesAgo(5), taken_at: minutesAgo(5) }));
  const fresh = alert('ALR-9901', 'Alert past the cap', 1);
  await openAlerts(page, () => [fresh, ...taken]);

  const row = rowFor(page, 'Alert past the cap');
  await toggleOf(row).click();
  await expect(detailsOf(row)).toBeVisible();

  await row.getByRole('button', { name: 'Take alert BruteForce from 203.0.113.34' }).click();
  await expect(page.locator('.action-error')).toHaveText(INVESTIGATION_FULL);
  // Still new, still on Main, still open.
  await expect(toggleOf(row)).toHaveAttribute('aria-expanded', 'true');
  await expect(detailsOf(row)).toBeVisible();
  const tabs = page.getByRole('tablist', { name: 'Alert queues' }).getByRole('tab');
  await expect(tabs.nth(0)).toHaveText(/^\s*Main\s+1\s*$/);
});

test('Create Case in an open row stays on the list and links to the case', async ({ page }) => {
  await openAlerts(page, () => BASE);
  const row = rowFor(page, 'Queued alert 3');
  await expect(row.getByRole('button', { name: /Create Case/ })).toHaveCount(0);   // not on the closed row
  await toggleOf(row).click();
  await detailsOf(row).getByRole('button', { name: /^Create Case for/ }).click();
  await expect(detailsOf(row).getByRole('link', { name: /^View case / })).toBeVisible();
  await expect(page).toHaveURL(/\/alerts$/);
  await expect(toggleOf(row)).toHaveAttribute('aria-expanded', 'true');
});
