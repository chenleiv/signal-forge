import { Page } from '@playwright/test';
import type { AlertSummaryMetrics, ThreatAlert } from '../src/app/shared/models/threat.models';
import { expect, test } from './fixtures';

/** threats.service.ts ALERTS_INTERVAL_MS: the alerts poll. */
const ALERTS_INTERVAL_MS = 15_000;

// Take and Close send the owner the UI shows (expected_owner). When the
// alert's owner changed meanwhile, the answer is 409, the dialog closes, the
// list reloads and the reason is shown. The test server runs in demo mode, so
// the 409 comes from the browser's mirror of the server rule
// (permissions.canPatchAlert), with the server's message.
//
// Logged in as the demo admin. The alerts list, the summary, /api/stats, the
// stream ticket and the stream socket are stubbed (as in alerts-take.e2e.ts).
// The list's owner changes when the test says so; the next poll brings it.

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();
const OWNER_CHANGED = "This alert's owner changed since you loaded it";

const alert = (owner: string | null): ThreatAlert => ({
  id: 'ALR-7001', source: 'behavioral', detection_source: 'behavioral_detection',
  type: 'BruteForce', severity: 'high', ip: '203.0.113.34',
  country: 'Russia', country_code: 'RU', affected_asset: 'vpn-gw-01',
  mitre_technique: 'T1110', confidence_score: 80, risk_score: 70,
  message: 'Alert someone takes meanwhile', status: owner ? 'acknowledged' : 'new', created_at: minutesAgo(5),
  acknowledged_at: owner ? minutesAgo(1) : null, owner, taken_at: owner ? minutesAgo(1) : null,
  event_timeline: [],
});

const SUMMARY: AlertSummaryMetrics = {
  active_threats: 1, critical_alerts: 0, mttr_min: null, top_attack_type: 'BruteForce', blocked_indicators: 0,
};

/** Stubs the page; returns a switch that makes the list show the alert taken by "analyst". */
async function stubPage(page: Page): Promise<() => void> {
  let taken = false;
  await page.route(url => url.pathname === '/api/alerts', route =>
    route.request().method() === 'GET' ? route.fulfill({ json: [alert(taken ? 'analyst' : null)] }) : route.fallback());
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
  return () => { taken = true; };
}

const cardsAtRest = (page: Page) =>
  page.locator('.alert-card:not(.sk-card)').evaluateAll(cards =>
    Promise.all(cards.flatMap(c => c.getAnimations().map(a => a.finished.catch(() => undefined)))));

const isPlainAlertsGet = (url: string) => {
  const u = new URL(url);
  return u.pathname === '/api/alerts' && !u.searchParams.has('include_dismissed');
};

test('Close on an alert someone took meanwhile is refused with 409 and the list reloads', async ({ page }) => {
  test.setTimeout(ALERTS_INTERVAL_MS + 30_000);   // waits for one alerts poll
  const takeMeanwhile = await stubPage(page);
  await page.goto('/alerts');
  await page.locator('.alert-card:not(.sk-card)').first().waitFor();
  await cardsAtRest(page);

  // The dialog opens on the alert shown as unowned.
  await page.getByRole('button', { name: 'Close alert BruteForce from 203.0.113.34' }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toBeVisible();

  // Meanwhile an analyst takes it; the next poll tells the app.
  takeMeanwhile();
  await page.waitForResponse(r => isPlainAlertsGet(r.url()), { timeout: ALERTS_INTERVAL_MS + 5_000 });

  await dialog.getByRole('radio').first().check();
  await dialog.locator('.dlg-confirm').click();

  await expect(dialog).toHaveCount(0);
  await expect(page.locator('.action-error')).toHaveText(OWNER_CHANGED);
  // Not closed: it is now in Investigation, owned by the analyst.
  const tabs = page.getByRole('tablist', { name: 'Alert queues' }).getByRole('tab');
  await expect(tabs.nth(0)).toHaveText(/^\s*Main\s+0\s*$/);
  await expect(tabs.nth(1)).toHaveText(/^\s*Investigation\s+1\s*$/);
});

test('Take on an alert shown as unowned goes through when nothing changed', async ({ page }) => {
  await stubPage(page);
  await page.goto('/alerts');
  await page.locator('.alert-card:not(.sk-card)').first().waitFor();
  await cardsAtRest(page);

  await page.getByRole('button', { name: 'Take alert BruteForce from 203.0.113.34' }).click();
  const tabs = page.getByRole('tablist', { name: 'Alert queues' }).getByRole('tab');
  await expect(tabs.nth(1)).toHaveText(/^\s*Investigation\s+1\s*$/);
  await expect(page.locator('.action-error')).toHaveCount(0);
});
