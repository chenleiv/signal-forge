import { Page } from '@playwright/test';
import type { AlertSummaryMetrics, ThreatAlert } from '../src/app/shared/models/threat.models';
import { expect, test } from './fixtures';

// Alert detail drawer minimum sizes, the same rules as the alert cards
// (alerts-sizing.e2e.ts): text at least 12px (values, the description and
// timeline events 13px), uppercase labels 10px, and every action and the
// close button at least 32px tall, 44px on touch screens.
//
// The alerts list, the alerts summary, /api/stats, the stream ticket and the
// stream socket are stubbed (as in alerts-sizing.e2e.ts), so this spec uses
// none of the per-IP limits and does not wait for the simulated feed.
// Every test starts logged in as the demo admin (see auth.setup.ts).

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();

// Long, unbroken values on purpose: the drawer must wrap them at phone width.
const ALERT: ThreatAlert = {
  id: 'ALR-4001', source: 'behavioral', detection_source: 'behavioral_detection',
  type: 'CredentialStuffingAgainstSingleSignOnPortal', severity: 'critical', ip: '203.0.113.34',
  country: 'Russia', country_code: 'RU',
  affected_asset: 'prod-eu-west-1-payments-api-gateway-node-07.internal.example',
  mitre_technique: 'T1110.004', confidence_score: 92, risk_score: 88,
  risk_factors: {
    geo:             { value: 90, weight: 0.2, simulated: true },
    recent_activity: { value: 85, weight: 0.3, simulated: false },
    reputation:      { value: 95, weight: 0.2, simulated: true },
    asset:           { value: 80, weight: 0.15, simulated: true },
    confidence:      { value: 92, weight: 0.15, simulated: true },
  },
  message: 'Repeated failed SSH logins from one source within 10 minutes against vpn-gw-01.example',
  status: 'new', created_at: minutesAgo(3), acknowledged_at: null,
  event_timeline: [
    { event: 'Detection', type: 'detection', at: minutesAgo(5),
      description: 'Behavioral baseline exceeded: /api/v2/auth/sso/callback?redirect_uri=https://portal.example/landing' },
    { event: 'Login attempts', type: 'attempt', at: minutesAgo(4),
      description: '42 failed logins in 10 minutes' },
    { event: 'Alert raised', type: 'alert', at: minutesAgo(3),
      description: 'Risk score 88 crossed the critical threshold' },
  ],
};

const SUMMARY: AlertSummaryMetrics = {
  active_threats: 1, critical_alerts: 1, mttr_min: 8,
  top_attack_type: 'BruteForce', blocked_indicators: 0,
};

async function stubPage(page: Page) {
  await page.route(url => url.pathname === '/api/alerts', route =>
    route.request().method() === 'GET' ? route.fulfill({ json: [ALERT] }) : route.fallback());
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

/** Wait until every animation and transition inside the drawer has ended (a
 *  cancelled one counts as ended), so no box is read mid-transform; see
 *  "Alerts page: minimum text sizes and 32px actions" in docs/DECISIONS.md.
 *  Only the drawer's own animations: the topbar pulses never finish. */
const drawerAtRest = (page: Page) =>
  page.locator('.drawer-panel').evaluate(el =>
    Promise.all(el.getAnimations({ subtree: true }).map(a => a.finished.catch(() => undefined))));

/** The cards slide in; wait for that too, so the click lands on a still card. */
const cardsAtRest = (page: Page) =>
  page.locator('.alert-card:not(.sk-card)').evaluateAll(cards =>
    Promise.all(cards.flatMap(c => c.getAnimations().map(a => a.finished.catch(() => undefined)))));

async function openDrawer(page: Page) {
  await stubPage(page);
  await page.goto('/alerts');
  const card = page.locator('.alert-card:not(.sk-card)').first();
  await card.waitFor();
  await cardsAtRest(page);
  await card.locator('.row-toggle').click();
  await card.getByRole('button', { name: /^Full details/ }).click();
  await page.locator('app-alert-detail-drawer .drawer-body').waitFor();
  await drawerAtRest(page);
}

const drawer = 'app-alert-detail-drawer';

const fontSize = (page: Page, selector: string) =>
  page.locator(selector).first().evaluate(el => parseFloat(getComputedStyle(el).fontSize));

test('drawer text is at least 12px; values, description and events 13px', async ({ page }) => {
  await openDrawer(page);
  for (const part of ['.info-val', '.alert-message', '.mitre-type', '.tl-event']) {
    expect(await fontSize(page, `${drawer} ${part}`), part).toBeGreaterThanOrEqual(13);
  }
  for (const part of [
    '.info-key', '.action-btn', '.factor-name', '.factor-value', '.factor-points',
    '.factor-note', '.mitre-chip', '.tl-desc', '.tl-time',
  ]) {
    expect(await fontSize(page, `${drawer} ${part}`), part).toBeGreaterThanOrEqual(12);
  }
  // Uppercase labels and badges keep the 10px label size.
  for (const part of ['.drawer-label', '.section-title', '.sev-badge', '.source-chip', '.risk-sub']) {
    expect(await fontSize(page, `${drawer} ${part}`), part).toBeGreaterThanOrEqual(10);
  }
});

test('drawer actions and the close button meet the minimum size', async ({ page, isMobile }) => {
  await openDrawer(page);
  // Touch screens (phone and tablet projects) need 44px targets.
  const min = isMobile ? 44 : 32;
  const actions = await page.locator(`${drawer} .action-btn`).all();
  expect(actions.length).toBe(3);   // Create Case, Investigate IP, Hunt IP
  for (const a of actions) {
    const box = (await a.boundingBox())!;
    expect(box.height, await a.innerText()).toBeGreaterThanOrEqual(min);
  }
  const close = (await page.locator(`${drawer} .close-btn`).boundingBox())!;
  expect(close.width).toBeGreaterThanOrEqual(min);
  expect(close.height).toBeGreaterThanOrEqual(min);
});

test('long values wrap inside the drawer instead of widening it', async ({ page }) => {
  await openDrawer(page);
  const host = await page.locator(drawer).boundingBox();
  const right = host!.x + host!.width;
  for (const part of ['.drawer-title', '.info-val', '.tl-desc', '.alert-message', '.mitre-row']) {
    for (const el of await page.locator(`${drawer} ${part}`).all()) {
      const box = (await el.boundingBox())!;
      expect(box.x + box.width, part).toBeLessThanOrEqual(right);
    }
  }
  const overflow = await page.locator(`${drawer} .drawer-body`)
    .evaluate(el => el.scrollWidth - el.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});
