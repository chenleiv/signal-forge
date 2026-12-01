import { Page } from '@playwright/test';
import type { AlertSummaryMetrics, ThreatAlert } from '../src/app/shared/models/threat.models';
import { expect, test } from './fixtures';

// Close an alert with a verdict and a summary, in a small dialog. Every test
// starts logged in as the demo admin (username "admin", see auth.setup.ts),
// and the server runs in demo mode: Close is simulated in the browser and
// never sent, and a reload clears it.
//
// The alerts list (active and with include_dismissed), the alerts summary,
// /api/stats, the stream ticket and the stream socket are stubbed (as in
// alerts-take.e2e.ts), so this spec uses none of the per-IP limits. Sizes
// are measured only after the cards' and the dialog's animations end (see
// "measures at rest" in docs/DECISIONS.md), with exact thresholds.

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();

const alert = (id: string, status: ThreatAlert['status'], message: string, extra: Partial<ThreatAlert> = {}): ThreatAlert => ({
  id, source: 'behavioral', detection_source: 'behavioral_detection',
  type: 'BruteForce', severity: 'high', ip: '203.0.113.34',
  country: 'Russia', country_code: 'RU', affected_asset: 'vpn-gw-01',
  mitre_technique: 'T1110', confidence_score: 80, risk_score: 70,
  message, status, created_at: minutesAgo(30),
  acknowledged_at: null, owner: null, taken_at: null,
  event_timeline: [],
  ...extra,
});

const ACTIVE: ThreatAlert[] = [
  alert('ALR-6001', 'new', 'New alert to close'),
  alert('ALR-6002', 'new', 'Another new alert'),
];

const CLOSED: ThreatAlert[] = [
  alert('ALR-6009', 'dismissed', 'Closed earlier', {
    verdict: 'benign', summary: 'Scheduled vulnerability scan', closed_by: 'manager', closed_at: minutesAgo(10),
  }),
];

const SUMMARY: AlertSummaryMetrics = {
  active_threats: 2, critical_alerts: 0, mttr_min: null,
  top_attack_type: 'BruteForce', blocked_indicators: 0,
};

/** Returns the alert PATCH requests that reached the network (none in demo mode). */
async function stubPage(page: Page): Promise<string[]> {
  const patches: string[] = [];
  await page.route(url => url.pathname.startsWith('/api/alerts/ALR-'), route => {
    patches.push(route.request().method());
    return route.fallback();
  });
  await page.route(url => url.pathname === '/api/alerts', route => {
    if (route.request().method() !== 'GET') return route.fallback();
    const all = new URL(route.request().url()).searchParams.get('include_dismissed') === 'true';
    return route.fulfill({ json: all ? [...ACTIVE, ...CLOSED] : ACTIVE });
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
  return patches;
}

/** Each card's own animations, as in alerts-sizing.e2e.ts. */
const cardsAtRest = (page: Page) =>
  page.locator('.alert-card:not(.sk-card)').evaluateAll(cards =>
    Promise.all(cards.flatMap(c => c.getAnimations().map(a => a.finished.catch(() => undefined)))));

/** The dialog and everything in it, at rest. */
const dialogAtRest = (page: Page) =>
  page.locator('app-close-alert-dialog').evaluate(host =>
    Promise.all([host, ...host.querySelectorAll('*')].flatMap(el =>
      el.getAnimations().map(a => a.finished.catch(() => undefined)))));

async function openAlerts(page: Page): Promise<string[]> {
  const patches = await stubPage(page);
  await page.goto('/alerts');
  await page.locator('.alert-card:not(.sk-card)').first().waitFor();
  await cardsAtRest(page);
  return patches;
}

const tabs = (page: Page) => page.getByRole('tablist', { name: 'Alert queues' }).getByRole('tab');
const cardFor = (page: Page, message: string) =>
  page.locator('.alert-card:not(.sk-card)', { has: page.locator('.alert-message', { hasText: message }) });
const closeButton = (page: Page, message: string) =>
  cardFor(page, message).getByRole('button', { name: 'Close alert BruteForce from 203.0.113.34' });
const dialog = (page: Page) => page.getByRole('dialog', { name: 'Close alert' });

async function openDialog(page: Page, message = 'New alert to close') {
  await closeButton(page, message).click();
  await expect(dialog(page)).toBeVisible();
  await dialogAtRest(page);
}

test('Close opens a labelled dialog that keeps focus and returns it on Escape', async ({ page }) => {
  await openAlerts(page);
  const trigger = closeButton(page, 'New alert to close');
  await expect(trigger).toHaveText('Close');
  await expect(page.getByRole('button', { name: /Dismiss/ })).toHaveCount(0);
  await openDialog(page);

  const d = dialog(page);
  await expect(d).toHaveAttribute('aria-modal', 'true');
  await expect(d.getByRole('group', { name: /Verdict/ })).toBeVisible();
  const first = d.getByRole('radio', { name: 'True positive' });
  await expect(first).toBeFocused();
  await expect(d.getByRole('textbox', { name: /Summary/ })).toBeVisible();

  // Tab order inside: verdict group, summary, Cancel, Close alert, then wraps.
  await page.keyboard.press('Tab');
  await expect(d.getByRole('textbox', { name: /Summary/ })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(d.getByRole('button', { name: 'Cancel' })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(d.getByRole('button', { name: 'Close alert' })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(first).toBeFocused();
  await page.keyboard.press('Shift+Tab');
  await expect(d.getByRole('button', { name: 'Close alert' })).toBeFocused();

  await page.keyboard.press('Escape');
  await expect(d).toHaveCount(0);
  await expect(trigger).toBeFocused();
  await expect(tabs(page).nth(0)).toHaveText(/^\s*Main\s+2\s*$/);   // nothing closed
});

test('Close needs a verdict, then moves the alert to Closed with its verdict, in the browser only', async ({ page }) => {
  const patches = await openAlerts(page);
  await expect(tabs(page).nth(2)).toHaveText(/^\s*Closed\s+1\s*$/);
  await openDialog(page);
  const d = dialog(page);

  await d.getByRole('button', { name: 'Close alert' }).click();
  await expect(d.getByRole('alert')).toHaveText('Choose a verdict');

  await d.getByRole('radio', { name: 'False positive' }).check();
  const summary = d.getByRole('textbox', { name: /Summary/ });
  await summary.fill('VPN health check from the monitoring host');
  await expect(d.locator('#close-alert-counter')).toHaveText(/^\s*41 \/ 280/);
  await d.getByRole('button', { name: 'Close alert' }).click();

  await expect(d).toHaveCount(0);
  await expect(tabs(page).nth(0)).toHaveText(/^\s*Main\s+1\s*$/);
  await expect(tabs(page).nth(2)).toHaveText(/^\s*Closed\s+2\s*$/);
  await expect(page.locator('#alerts-tabpanel')).toBeFocused();   // the card is gone

  await tabs(page).nth(2).click();
  await cardsAtRest(page);
  const closedCard = cardFor(page, 'New alert to close');
  await expect(closedCard.locator('.dismissed-indicator')).toHaveText('Closed');
  await expect(closedCard.locator('.verdict-badge')).toHaveText('False positive');
  await expect(closedCard.locator('.close-summary')).toHaveText('VPN health check from the monitoring host');
  await expect(closedCard.locator('.closed-by')).toHaveText(/Closed by admin · \d+s ago/);
  const earlier = cardFor(page, 'Closed earlier');
  await expect(earlier.locator('.verdict-badge')).toHaveText('Benign');
  await expect(earlier.locator('.closed-by')).toHaveText(/Closed by manager · 10m ago/);
  expect(patches).toEqual([]);   // simulated, never sent

  await page.reload();
  await page.locator('.alert-card:not(.sk-card)').first().waitFor();
  await expect(tabs(page).nth(0)).toHaveText(/^\s*Main\s+2\s*$/);   // cleared on reload
  await expect(tabs(page).nth(2)).toHaveText(/^\s*Closed\s+1\s*$/);
});

test('Close controls are at least 32px tall, 44px on touch screens, measured at rest', async ({ page, isMobile }) => {
  await openAlerts(page);
  const min = isMobile ? 44 : 32;
  const width = page.viewportSize()!.width;

  const trigger = (await closeButton(page, 'New alert to close').boundingBox())!;
  expect(trigger.height).toBeGreaterThanOrEqual(min);
  expect(trigger.x + trigger.width).toBeLessThanOrEqual(width);

  await openDialog(page);
  const d = dialog(page);
  const dialogBox = (await d.boundingBox())!;
  expect(dialogBox.x).toBeGreaterThanOrEqual(0);
  expect(dialogBox.x + dialogBox.width).toBeLessThanOrEqual(width);

  const targets = [
    ...await d.locator('.verdict-option').all(),
    d.getByRole('button', { name: 'Cancel' }),
    d.getByRole('button', { name: 'Close alert' }),
  ];
  expect(targets.length).toBe(5);
  for (const t of targets) {
    const box = (await t.boundingBox())!;
    expect(box.height).toBeGreaterThanOrEqual(min);
    expect(box.x + box.width).toBeLessThanOrEqual(width);
  }
  const fontSize = await d.getByRole('button', { name: 'Cancel' }).evaluate(el => parseFloat(getComputedStyle(el).fontSize));
  expect(fontSize).toBeGreaterThanOrEqual(12);
});
