import { Page } from '@playwright/test';
import type { AlertSummaryMetrics, ThreatAlert } from '../src/app/shared/models/threat.models';
import { expect, test } from './fixtures';

// Alerts page minimum sizes: card text at least 12px (the message 13px), and
// card actions and filter chips at least 32px tall, 44px on touch screens.
//
// The alerts list, the alerts summary, /api/stats, the stream ticket and the
// stream socket are stubbed (as in export-menu-clipping.e2e.ts), so this spec
// uses none of the per-IP limits and does not wait for the simulated feed.
// Every test starts logged in as the demo admin (see auth.setup.ts).

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();

const ALERTS: ThreatAlert[] = [
  {
    id: 'ALR-3001', source: 'behavioral', detection_source: 'behavioral_detection',
    type: 'BruteForce', severity: 'critical', ip: '203.0.113.34',
    country: 'Russia', country_code: 'RU', affected_asset: 'vpn-gw-01',
    mitre_technique: 'T1110', confidence_score: 92, risk_score: 88,
    message: 'Repeated failed SSH logins from one source within 10 minutes',
    status: 'new', created_at: minutesAgo(3), acknowledged_at: null,
    event_timeline: [],
  },
  {
    id: 'ALR-3002', source: 'rule', detection_source: 'sigma_rule',
    type: 'SQLi', severity: 'high', ip: '198.51.100.12',
    country: 'Netherlands', country_code: 'NL', affected_asset: 'web-app-02',
    mitre_technique: 'T1190', confidence_score: 78, risk_score: 71,
    message: 'SQL injection pattern in a login form parameter',
    status: 'acknowledged', created_at: minutesAgo(20), acknowledged_at: minutesAgo(12),
    event_timeline: [],
  },
];

const SUMMARY: AlertSummaryMetrics = {
  active_threats: 2, critical_alerts: 1, mttr_min: 8,
  top_attack_type: 'BruteForce', blocked_indicators: 0,
};

async function stubPage(page: Page) {
  await page.route(url => url.pathname === '/api/alerts', route =>
    route.request().method() === 'GET' ? route.fulfill({ json: ALERTS }) : route.fallback());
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

/** Cards enter with `slideIn` (a translateY). Playwright reads boxes from the
 *  transformed quad, and mid-slide Chromium's float math can put a 44px button
 *  one float32 step short (43.999969482421875 on CI, tablet). Wait until each
 *  card's own animations end; a cancelled one counts as ended. Only the
 *  cards' own animations: the topbar pulses never finish. */
const cardsAtRest = (page: Page) =>
  page.locator('.alert-card:not(.sk-card)').evaluateAll(cards =>
    Promise.all(cards.flatMap(c => c.getAnimations().map(a => a.finished.catch(() => undefined)))));

async function openAlerts(page: Page) {
  await stubPage(page);
  await page.goto('/alerts');
  await page.locator('.alert-card:not(.sk-card)').first().waitFor();
  await cardsAtRest(page);
}

const fontSize = (page: Page, selector: string) =>
  page.locator(selector).first().evaluate(el => parseFloat(getComputedStyle(el).fontSize));

test('alert card text is at least 12px, the message 13px', async ({ page }) => {
  await openAlerts(page);
  const card = '.alert-card:not(.sk-card)';
  expect(await fontSize(page, `${card} .alert-message`)).toBeGreaterThanOrEqual(13);
  expect(await fontSize(page, `${card} .alert-type`)).toBeGreaterThanOrEqual(13);
  for (const part of ['.alert-ip', '.risk-score-badge', '.alert-time', '.act-btn']) {
    expect(await fontSize(page, `${card} ${part}`), part).toBeGreaterThanOrEqual(12);
  }
  expect(await fontSize(page, '.filter-panel .filter-btn')).toBeGreaterThanOrEqual(13);
});

test('card actions and filter chips meet the minimum height', async ({ page, isMobile }) => {
  await openAlerts(page);
  // Touch screens (phone and tablet projects) need 44px actions.
  const minAction = isMobile ? 44 : 32;
  const actions = await page.locator('.alert-card:not(.sk-card) .act-btn').all();
  expect(actions.length).toBeGreaterThan(0);
  for (const a of actions) {
    expect((await a.boundingBox())!.height).toBeGreaterThanOrEqual(minAction);
  }
  for (const chip of await page.locator('.filter-panel .filter-btn').all()) {
    expect((await chip.boundingBox())!.height).toBeGreaterThanOrEqual(32);
  }
});
