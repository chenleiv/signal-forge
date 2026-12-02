import { Page } from '@playwright/test';
import type { AlertSummaryMetrics, ThreatAlert } from '../src/app/shared/models/threat.models';
import { expect, test } from './fixtures';

// The Close dialog keeps focus after a click on its backdrop, and keeps the
// typed summary when the close request fails. Every test starts logged in
// as the demo admin (see auth.setup.ts).
//
// The alerts list, the alerts summary, /api/stats, the stream ticket and the
// stream socket are stubbed (as in alerts-close.e2e.ts), so this spec uses
// none of the per-IP limits. The failed-close test also stubs /api/config
// as not demo mode, so the browser sends the PATCH (demo mode would simulate
// it) and the stub answers 503; the real server never receives it. Nothing
// is measured, and the dialog is used only after its animations end.

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();

const ACTIVE: ThreatAlert[] = [{
  id: 'ALR-7001', source: 'behavioral', detection_source: 'behavioral_detection',
  type: 'BruteForce', severity: 'high', ip: '203.0.113.34',
  country: 'Russia', country_code: 'RU', affected_asset: 'vpn-gw-01',
  mitre_technique: 'T1110', confidence_score: 80, risk_score: 70,
  message: 'New alert to close', status: 'new', created_at: minutesAgo(30),
  acknowledged_at: null, owner: null, taken_at: null, event_timeline: [],
}];

const SUMMARY: AlertSummaryMetrics = {
  active_threats: 1, critical_alerts: 0, mttr_min: null,
  top_attack_type: 'BruteForce', blocked_indicators: 0,
};

async function stubPage(page: Page): Promise<void> {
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
}

const cardsAtRest = (page: Page) =>
  page.locator('.alert-card:not(.sk-card)').evaluateAll(cards =>
    Promise.all(cards.flatMap(c => c.getAnimations().map(a => a.finished.catch(() => undefined)))));

const dialogAtRest = (page: Page) =>
  page.locator('app-close-alert-dialog').evaluate(host =>
    Promise.all([host, ...host.querySelectorAll('*')].flatMap(el =>
      el.getAnimations().map(a => a.finished.catch(() => undefined)))));

const dialog = (page: Page) => page.getByRole('dialog', { name: 'Close alert' });

async function openDialog(page: Page) {
  await page.goto('/alerts');
  await page.locator('.alert-card:not(.sk-card)').first().waitFor();
  await cardsAtRest(page);
  await page.getByRole('button', { name: 'Close alert BruteForce from 203.0.113.34' }).click();
  await expect(dialog(page)).toBeVisible();
  await dialogAtRest(page);
}

const focusInsideDialog = (page: Page) =>
  page.evaluate(() => !!document.activeElement?.closest('[role="dialog"]'));

test('Tab after a click on the backdrop keeps focus inside the Close dialog', async ({ page }) => {
  await stubPage(page);
  await openDialog(page);
  const d = dialog(page);

  // A corner of the backdrop, outside the dialog box.
  await page.locator('.close-backdrop').click({ position: { x: 4, y: 4 } });
  await expect(d).toBeVisible();                                  // a backdrop click does not close it
  expect(await page.evaluate(() => document.activeElement === document.body)).toBe(true);

  await page.keyboard.press('Tab');
  expect(await focusInsideDialog(page)).toBe(true);
  await expect(d.getByRole('radio', { name: 'True positive' })).toBeFocused();

  await page.locator('.close-backdrop').click({ position: { x: 4, y: 4 } });
  await page.keyboard.press('Shift+Tab');
  await expect(d.getByRole('button', { name: 'Close alert' })).toBeFocused();

  // Escape still closes it and returns focus to the Close button.
  await page.keyboard.press('Escape');
  await expect(d).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Close alert BruteForce from 203.0.113.34' })).toBeFocused();
});

test('a failed close keeps the dialog open with the typed summary and the error', async ({ page }) => {
  await stubPage(page);
  await page.route(url => url.pathname === '/api/config', route =>
    route.request().method() === 'GET' ? route.fulfill({ json: { demo_mode: false } }) : route.fallback());
  const patches: string[] = [];
  await page.route(url => url.pathname === '/api/alerts/ALR-7001', route => {
    if (route.request().method() !== 'PATCH') return route.fallback();
    patches.push(route.request().postData() ?? '');
    return route.fulfill({ status: 503, json: { detail: 'Service Unavailable' } });
  });
  await openDialog(page);
  const d = dialog(page);

  await d.getByRole('radio', { name: 'False positive' }).check();
  const summary = d.getByRole('textbox', { name: /Summary/ });
  await summary.fill('VPN health check from the monitoring host');
  await d.getByRole('button', { name: 'Close alert' }).click();

  await expect(d.getByRole('alert')).toHaveText('Could not close the alert. Try again.');
  expect(patches).toHaveLength(1);
  await expect(d).toBeVisible();
  await expect(summary).toHaveValue('VPN health check from the monitoring host');
  await expect(d.getByRole('radio', { name: 'False positive' })).toBeChecked();
  await expect(d.getByRole('button', { name: 'Close alert' })).toHaveAttribute('aria-disabled', 'false');
  await expect(page.locator('.action-error')).toHaveCount(0);
});
