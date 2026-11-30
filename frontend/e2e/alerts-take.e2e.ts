import { Page } from '@playwright/test';
import type { AlertSummaryMetrics, ThreatAlert } from '../src/app/shared/models/threat.models';
import { expect, test } from './fixtures';

// Take an alert with an owner, and the Investigation tab's Mine/All view.
// Every test starts logged in as the demo admin (username "admin", see
// auth.setup.ts), and the server runs in demo mode: Take is simulated in
// the browser and never sent, and a reload clears it.
//
// The alerts list, the alerts summary, /api/stats, the stream ticket and the
// stream socket are stubbed (as in alerts-tabs.e2e.ts), so this spec uses
// none of the per-IP limits. Sizes are measured only after the cards' entry
// animations end (see "measures at rest" in docs/DECISIONS.md).

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();

const alert = (id: string, status: ThreatAlert['status'], message: string, owner: string | null = null): ThreatAlert => ({
  id, source: 'behavioral', detection_source: 'behavioral_detection',
  type: 'BruteForce', severity: 'high', ip: '203.0.113.34',
  country: 'Russia', country_code: 'RU', affected_asset: 'vpn-gw-01',
  mitre_technique: 'T1110', confidence_score: 80, risk_score: 70,
  message, status, created_at: minutesAgo(5),
  acknowledged_at: status === 'acknowledged' ? minutesAgo(2) : null,
  owner, taken_at: status === 'acknowledged' ? minutesAgo(2) : null,
  event_timeline: [],
});

const ACTIVE: ThreatAlert[] = [
  alert('ALR-5001', 'new', 'New alert to take'),
  alert('ALR-5002', 'acknowledged', 'Alert the admin owns', 'admin'),
  alert('ALR-5003', 'acknowledged', 'Alert an analyst owns', 'analyst'),
];

const SUMMARY: AlertSummaryMetrics = {
  active_threats: 3, critical_alerts: 0, mttr_min: 3,
  top_attack_type: 'BruteForce', blocked_indicators: 0,
};

/** Returns the alert PATCH requests that reached the network (none in demo mode). */
async function stubPage(page: Page): Promise<string[]> {
  const patches: string[] = [];
  await page.route(url => url.pathname.startsWith('/api/alerts/ALR-'), route => {
    patches.push(route.request().method());
    return route.fallback();
  });
  await page.route(url => url.pathname === '/api/alerts', route =>
    route.request().method() === 'GET' ? route.fulfill({ json: ACTIVE }) : route.fallback());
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
  return patches;
}

/** Each card's own animations, as in alerts-sizing.e2e.ts. */
const cardsAtRest = (page: Page) =>
  page.locator('.alert-card:not(.sk-card)').evaluateAll(cards =>
    Promise.all(cards.flatMap(c => c.getAnimations().map(a => a.finished.catch(() => undefined)))));

async function openAlerts(page: Page): Promise<string[]> {
  const patches = await stubPage(page);
  await page.goto('/alerts');
  await page.locator('.alert-card:not(.sk-card)').first().waitFor();
  await cardsAtRest(page);
  return patches;
}

const tabs = (page: Page) => page.getByRole('tablist', { name: 'Alert queues' }).getByRole('tab');
const messages = (page: Page) => page.locator('[role="tabpanel"] .alert-card:not(.sk-card) .alert-message');
const viewBtn = (page: Page, label: 'Mine' | 'All') =>
  page.getByRole('group', { name: 'Investigation view' }).locator('.view-btn', { hasText: new RegExp(`^\\s*${label}\\b`) });
const cardFor = (page: Page, message: string) =>
  page.locator('.alert-card:not(.sk-card)', { has: page.locator('.alert-message', { hasText: message }) });

async function openInvestigation(page: Page) {
  await tabs(page).nth(1).click();
  await expect(tabs(page).nth(1)).toHaveAttribute('aria-selected', 'true');
  await cardsAtRest(page);
}

test('Investigation starts on Mine; All shows every owner; counts stay right', async ({ page }) => {
  await openAlerts(page);
  await expect(page.getByRole('group', { name: 'Investigation view' })).toHaveCount(0);   // not on Main
  await expect(tabs(page).nth(1)).toHaveText(/^\s*Investigation\s+2\s*$/);

  await openInvestigation(page);
  await expect(viewBtn(page, 'Mine')).toHaveAttribute('aria-pressed', 'true');
  await expect(viewBtn(page, 'Mine')).toHaveText(/^\s*Mine\s+1\s*$/);
  await expect(viewBtn(page, 'All')).toHaveText(/^\s*All\s+2\s*$/);
  await expect(messages(page)).toHaveText(['Alert the admin owns']);
  await expect(cardFor(page, 'Alert the admin owns').locator('.owner-indicator')).toHaveText(/Owner: admin \(you\)/);

  await viewBtn(page, 'All').click();
  await expect(viewBtn(page, 'All')).toHaveAttribute('aria-pressed', 'true');
  await expect(messages(page)).toHaveText(['Alert the admin owns', 'Alert an analyst owns']);
  await expect(tabs(page).nth(1)).toHaveText(/^\s*Investigation\s+2\s*$/);
  // The admin may take over an analyst's alert.
  await expect(cardFor(page, 'Alert an analyst owns').locator('.owner-indicator')).toHaveText(/Owner: analyst/);
  await expect(cardFor(page, 'Alert an analyst owns').getByRole('button', { name: /^Take over alert/ })).toBeVisible();
});

test('Take moves an alert to Mine with the demo user as owner, in the browser only', async ({ page }) => {
  const patches = await openAlerts(page);
  const take = cardFor(page, 'New alert to take').getByRole('button', { name: 'Take alert BruteForce from 203.0.113.34' });
  await expect(take).toHaveText('Take');
  await expect(take).toHaveAttribute('title', /you become its owner/);
  await expect(page.getByRole('button', { name: /Acknowledge/ })).toHaveCount(0);
  await take.click();

  await expect(messages(page)).toHaveCount(0);
  await expect(tabs(page).nth(0)).toHaveText(/^\s*Main\s+0\s*$/);
  await expect(tabs(page).nth(1)).toHaveText(/^\s*Investigation\s+3\s*$/);
  await openInvestigation(page);
  await expect(viewBtn(page, 'Mine')).toHaveText(/^\s*Mine\s+2\s*$/);
  await expect(cardFor(page, 'New alert to take').locator('.owner-indicator')).toHaveText(/Owner: admin \(you\)/);
  expect(patches).toEqual([]);   // simulated, never sent

  await page.reload();
  await page.locator('.alert-card:not(.sk-card)').first().waitFor();
  await expect(tabs(page).nth(0)).toHaveText(/^\s*Main\s+1\s*$/);   // cleared on reload
});

test('Mine/All and Take are at least 32px tall, 44px on touch screens, measured at rest', async ({ page, isMobile }) => {
  await openAlerts(page);
  const min = isMobile ? 44 : 32;
  const width = page.viewportSize()!.width;

  const take = cardFor(page, 'New alert to take').locator('.act-take');
  const takeBox = (await take.boundingBox())!;
  expect(takeBox.height).toBeGreaterThanOrEqual(min);
  expect(takeBox.x + takeBox.width).toBeLessThanOrEqual(width);

  await openInvestigation(page);
  for (const label of ['Mine', 'All'] as const) {
    const box = (await viewBtn(page, label).boundingBox())!;
    expect(box.height).toBeGreaterThanOrEqual(min);
    expect(box.x + box.width).toBeLessThanOrEqual(width);
  }
  const fontSize = await viewBtn(page, 'Mine').evaluate(el => parseFloat(getComputedStyle(el).fontSize));
  expect(fontSize).toBeGreaterThanOrEqual(12);

  await viewBtn(page, 'All').click();
  await cardsAtRest(page);
  const over = cardFor(page, 'Alert an analyst owns').locator('.act-take');
  const overBox = (await over.boundingBox())!;
  expect(overBox.height).toBeGreaterThanOrEqual(min);
  expect(overBox.x + overBox.width).toBeLessThanOrEqual(width);
});
