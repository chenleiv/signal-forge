import { Page } from '@playwright/test';
import type { AlertSummaryMetrics, ThreatAlert } from '../src/app/shared/models/threat.models';
import { expect, test } from './fixtures';

// Create Case in the alert drawer loses a race: while the drawer is open,
// someone else closes the alert. In demo mode the browser decides (the
// simulator mirrors the server's rule), from the alert as last read.
//
// The alerts list, the summary, /api/stats, the stream ticket and the stream
// socket are stubbed (as in alerts-case-permission.e2e.ts). The list changes
// when the test says so; the next poll removes the alert from Main while an
// older one stays, so the page reloads the Closed list (closed elsewhere),
// and that read gives the simulator the closed copy.

/** threats.service.ts ALERTS_INTERVAL_MS: the alerts poll. */
const ALERTS_INTERVAL_MS = 15_000;

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();

const alert = (id: string, status: ThreatAlert['status'], message: string, age: number): ThreatAlert => ({
  id, source: 'behavioral', detection_source: 'behavioral_detection',
  type: 'BruteForce', severity: 'high', ip: '203.0.113.34',
  country: 'Russia', country_code: 'RU', affected_asset: 'vpn-gw-01',
  mitre_technique: 'T1110', confidence_score: 80, risk_score: 70,
  message, status, created_at: minutesAgo(age),
  acknowledged_at: null, owner: null, taken_at: null,
  ...(status === 'dismissed' ? { verdict: 'benign' as const, summary: null, closed_by: 'analyst', closed_at: minutesAgo(0) } : {}),
  event_timeline: [],
});

const TARGET = 'Alert closed by someone else';
const OLDER = 'Older alert that stays';

const SUMMARY: AlertSummaryMetrics = {
  active_threats: 2, critical_alerts: 0, mttr_min: null, top_attack_type: 'BruteForce', blocked_indicators: 0,
};

async function stubPage(page: Page, state: { closedElsewhere: boolean }) {
  await page.route(url => url.pathname === '/api/alerts', route => {
    if (route.request().method() !== 'GET') return route.fallback();
    const all = new URL(route.request().url()).searchParams.get('include_dismissed') === 'true';
    const older = alert('ALR-8101', 'new', OLDER, 10);
    if (!state.closedElsewhere) return route.fulfill({ json: [alert('ALR-8102', 'new', TARGET, 5), older] });
    const closed = alert('ALR-8102', 'dismissed', TARGET, 5);
    return route.fulfill({ json: all ? [closed, older] : [older] });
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

const cardFor = (page: Page, message: string) =>
  page.locator('.alert-card:not(.sk-card)', { has: page.locator('.alert-message', { hasText: message }) });
const drawer = (page: Page) => page.locator('app-alert-detail-drawer');

test('Create Case on an alert closed meanwhile shows the reason in the drawer and hides the button', async ({ page }) => {
  test.setTimeout(ALERTS_INTERVAL_MS + 30_000);   // waits for one alerts poll
  const state = { closedElsewhere: false };
  await stubPage(page, state);
  await page.goto('/alerts');
  await cardFor(page, TARGET).locator('.row-toggle').click();
  await cardFor(page, TARGET).getByRole('button', { name: /^Full details/ }).click();
  const createCase = drawer(page).getByRole('button', { name: 'Create Case' });
  await expect(createCase).toBeVisible();

  // Someone else closes it; the next poll tells the page, which reloads Closed.
  state.closedElsewhere = true;
  await page.waitForRequest(req =>
    new URL(req.url()).pathname === '/api/alerts' && new URL(req.url()).searchParams.get('include_dismissed') === 'true',
  { timeout: ALERTS_INTERVAL_MS + 5_000 });
  await expect(cardFor(page, TARGET)).toHaveCount(0);

  // The drawer still shows the alert as it was opened.
  await createCase.click();
  await expect(drawer(page).getByRole('alert')).toHaveText('This alert is closed');
  await expect(drawer(page).getByRole('button', { name: /Create Case|View Case|Creating/ })).toHaveCount(0);
  await expect(drawer(page).getByRole('button', { name: 'Investigate IP' })).toBeVisible();
});
