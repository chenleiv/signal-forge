import { Page } from '@playwright/test';
import type { AlertSummaryMetrics, ThreatAlert } from '../src/app/shared/models/threat.models';
import { expect, test } from './fixtures';

// Create Case in the alert drawer follows the Take and Close rule. Logged in
// as the demo admin (a lead): the button shows on someone else's alert and is
// hidden on a closed one. The analyst cases are covered by the unit tests
// (alerts.case-permission.spec.ts); the e2e login is the admin only.
//
// The alerts list, the summary, /api/stats, the stream ticket and the stream
// socket are stubbed (as in alerts-take.e2e.ts).

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();

const alert = (id: string, status: ThreatAlert['status'], message: string, owner: string | null = null): ThreatAlert => ({
  id, source: 'behavioral', detection_source: 'behavioral_detection',
  type: 'BruteForce', severity: 'high', ip: '203.0.113.34',
  country: 'Russia', country_code: 'RU', affected_asset: 'vpn-gw-01',
  mitre_technique: 'T1110', confidence_score: 80, risk_score: 70,
  message, status, created_at: minutesAgo(5),
  acknowledged_at: status === 'new' ? null : minutesAgo(2), owner,
  taken_at: status === 'new' ? null : minutesAgo(2),
  ...(status === 'dismissed' ? { verdict: 'benign' as const, summary: null, closed_by: 'analyst', closed_at: minutesAgo(1) } : {}),
  event_timeline: [],
});

const ACTIVE: ThreatAlert[] = [alert('ALR-8001', 'acknowledged', 'Alert an analyst owns', 'analyst')];
const CLOSED: ThreatAlert[] = [alert('ALR-8002', 'dismissed', 'Alert already closed', 'analyst')];

const SUMMARY: AlertSummaryMetrics = {
  active_threats: 1, critical_alerts: 0, mttr_min: 3, top_attack_type: 'BruteForce', blocked_indicators: 0,
};

async function stubPage(page: Page) {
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
}

const cardsAtRest = (page: Page) =>
  page.locator('.alert-card:not(.sk-card)').evaluateAll(cards =>
    Promise.all(cards.flatMap(c => c.getAnimations().map(a => a.finished.catch(() => undefined)))));

const tabs = (page: Page) => page.getByRole('tablist', { name: 'Alert queues' }).getByRole('tab');
const cardFor = (page: Page, message: string) =>
  page.locator('.alert-card:not(.sk-card)', { has: page.locator('.alert-message', { hasText: message }) });
const drawer = (page: Page) => page.locator('app-alert-detail-drawer');

/** Opens the row in place, then the drawer from its Full details button. */
async function openDrawer(page: Page, message: string) {
  const card = cardFor(page, message);
  await card.locator('.row-toggle').click();
  await card.getByRole('button', { name: /^Full details/ }).click();
}

async function openTab(page: Page, index: number) {
  await tabs(page).nth(index).click();
  await expect(tabs(page).nth(index)).toHaveAttribute('aria-selected', 'true');
  await cardsAtRest(page);
}

test.beforeEach(async ({ page }) => {
  await stubPage(page);
  await page.goto('/alerts');
  await expect(tabs(page).nth(1)).toHaveText(/^\s*Investigation\s+1\s*$/);
});

test('a lead sees Create Case in the drawer of an alert someone else owns', async ({ page }) => {
  await openTab(page, 1);
  await page.getByRole('group', { name: 'Investigation view' }).locator('.view-btn', { hasText: /^\s*All\b/ }).click();
  await cardsAtRest(page);
  await openDrawer(page, 'Alert an analyst owns');
  await expect(drawer(page).getByRole('button', { name: 'Create Case' })).toBeVisible();
});

test('the drawer of a closed alert has no Create Case, and keeps the IP pivots', async ({ page }) => {
  await openTab(page, 2);
  await openDrawer(page, 'Alert already closed');
  await expect(drawer(page).getByRole('button', { name: 'Investigate IP' })).toBeVisible();
  await expect(drawer(page).getByRole('button', { name: /Create Case|View Case/ })).toHaveCount(0);
});
