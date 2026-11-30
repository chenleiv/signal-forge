import { Page } from '@playwright/test';
import type { AlertSummaryMetrics, ThreatAlert } from '../src/app/shared/models/threat.models';
import { expect, test } from './fixtures';

// Alerts queue tabs: Main (new), Investigation (acknowledged), Closed
// (dismissed). A tablist with a count on each tab; tabs at least 32px tall,
// 44px on touch screens, the same rule as the card actions.
//
// The alerts list (active and with include_dismissed), the alerts summary,
// /api/stats, the stream ticket and the stream socket are stubbed (as in
// alerts-sizing.e2e.ts), so this spec uses none of the per-IP limits. Every
// test starts logged in as the demo admin (see auth.setup.ts).

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();

const alert = (id: string, status: ThreatAlert['status'], message: string): ThreatAlert => ({
  id, source: 'behavioral', detection_source: 'behavioral_detection',
  type: 'BruteForce', severity: 'high', ip: '203.0.113.34',
  country: 'Russia', country_code: 'RU', affected_asset: 'vpn-gw-01',
  mitre_technique: 'T1110', confidence_score: 80, risk_score: 70,
  message, status, created_at: minutesAgo(5),
  acknowledged_at: status === 'acknowledged' ? minutesAgo(2) : null,
  event_timeline: [],
});

const ACTIVE: ThreatAlert[] = [
  alert('ALR-4001', 'new', 'New alert one'),
  alert('ALR-4002', 'new', 'New alert two'),
  alert('ALR-4003', 'acknowledged', 'Alert under investigation'),
];
const DISMISSED: ThreatAlert[] = [alert('ALR-4004', 'dismissed', 'Closed alert')];

const SUMMARY: AlertSummaryMetrics = {
  active_threats: 3, critical_alerts: 0, mttr_min: 3,
  top_attack_type: 'BruteForce', blocked_indicators: 0,
};

async function stubPage(page: Page) {
  await page.route(url => url.pathname === '/api/alerts', route => {
    if (route.request().method() !== 'GET') return route.fallback();
    const all = new URL(route.request().url()).searchParams.get('include_dismissed') === 'true';
    return route.fulfill({ json: all ? [...ACTIVE, ...DISMISSED] : ACTIVE });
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

/** Measure at rest: cards enter with `slideIn` (a translateY), see
 *  alerts-sizing.e2e.ts and the "measures at rest" entries in DECISIONS.md. */
const cardsAtRest = (page: Page) =>
  page.locator('.alert-card:not(.sk-card)').evaluateAll(cards =>
    Promise.all(cards.flatMap(c => c.getAnimations().map(a => a.finished.catch(() => undefined)))));

async function openAlerts(page: Page) {
  await stubPage(page);
  await page.goto('/alerts');
  await page.locator('.alert-card:not(.sk-card)').first().waitFor();
  await cardsAtRest(page);
}

const tablist = (page: Page) => page.getByRole('tablist', { name: 'Alert queues' });
const messages = (page: Page) => page.locator('[role="tabpanel"] .alert-card:not(.sk-card) .alert-message');

test('three queue tabs with counts; each shows its own alerts', async ({ page }) => {
  await openAlerts(page);
  const tabs = tablist(page).getByRole('tab');
  await expect(tabs).toHaveCount(3);
  await expect(tabs.nth(0)).toHaveText(/^\s*Main\s+2\s*$/);
  await expect(tabs.nth(1)).toHaveText(/^\s*Investigation\s+1\s*$/);
  await expect(tabs.nth(2)).toHaveText(/^\s*Closed\s+1\s*$/);

  await expect(tabs.nth(0)).toHaveAttribute('aria-selected', 'true');
  await expect(messages(page)).toHaveText(['New alert one', 'New alert two']);

  await tabs.nth(1).click();
  await expect(tabs.nth(1)).toHaveAttribute('aria-selected', 'true');
  await page.locator('.view-toggle .view-btn', { hasText: /^\s*All\b/ }).click();
  await expect(messages(page)).toHaveText(['Alert under investigation']);

  await tabs.nth(2).click();
  await expect(messages(page)).toHaveText(['Closed alert']);
  await expect(page.locator('[role="tabpanel"] .act-btn')).toHaveCount(0);
});

test('arrow keys move the selected tab', async ({ page }) => {
  await openAlerts(page);
  const tabs = tablist(page).getByRole('tab');
  await tabs.nth(0).focus();
  await page.keyboard.press('ArrowRight');
  await expect(tabs.nth(1)).toBeFocused();
  await expect(tabs.nth(1)).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('End');
  await expect(tabs.nth(2)).toBeFocused();
  await page.keyboard.press('Home');
  await expect(tabs.nth(0)).toBeFocused();
});

test('tabs are at least 32px tall, 44px on touch screens, and fit the width', async ({ page, isMobile }) => {
  await openAlerts(page);
  const minTab = isMobile ? 44 : 32;
  const width = page.viewportSize()!.width;
  const tabs = await tablist(page).getByRole('tab').all();
  expect(tabs.length).toBe(3);
  for (const t of tabs) {
    const box = (await t.boundingBox())!;
    expect(box.height).toBeGreaterThanOrEqual(minTab);
    expect(box.x + box.width).toBeLessThanOrEqual(width);
  }
  const fontSize = await tabs[0].evaluate(el => parseFloat(getComputedStyle(el).fontSize));
  expect(fontSize).toBeGreaterThanOrEqual(13);
});
