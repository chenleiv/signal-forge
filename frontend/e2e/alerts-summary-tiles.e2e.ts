import { Page } from '@playwright/test';
import type { AlertSummaryMetrics, ThreatAlert } from '../src/app/shared/models/threat.models';
import { expect, test } from './fixtures';

// The summary tiles above the alert list: every label and value is readable
// in full (wrapped, never cut with an ellipsis), stays inside its tile, the
// tiles do not overlap, and the page does not scroll sideways. Runs on phone,
// tablet and desktop. Top Attack can be a rule name (up to 100 characters),
// so a long one is used.
//
// The alerts list, the summary, /api/stats, the stream ticket and the stream
// socket are stubbed (as in alerts-sizing.e2e.ts). Measured only after every
// animation on the page's cards and tiles has finished.

const LONG_RULE = 'Repeated SSH brute force from the same VPN exit node against vpn-gw-01';

const SUMMARY: AlertSummaryMetrics = {
  active_threats: 1284, critical_alerts: 312, mttr_min: 125.5, top_attack_type: LONG_RULE, blocked_indicators: 1000,
};

const ALERTS: ThreatAlert[] = [{
  id: 'ALR-9001', source: 'rule', detection_source: 'correlation_engine',
  type: 'BruteForce', severity: 'high', ip: '203.0.113.34',
  country: 'Russia', country_code: 'RU', affected_asset: 'vpn-gw-01',
  mitre_technique: 'T1110', confidence_score: 80, risk_score: 70,
  message: 'A new alert', status: 'new', created_at: new Date().toISOString(),
  acknowledged_at: null, owner: null, event_timeline: [],
}];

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

/** Every finite animation under the alerts page (cards slide in), finished. */
const atRest = (page: Page) =>
  page.locator('.alerts-page').evaluate(root =>
    Promise.all(root.getAnimations({ subtree: true })
      .filter(a => a.effect?.getComputedTiming().iterations !== Infinity)
      .map(a => a.finished.catch(() => undefined))));

test('summary tile labels and values are readable in full, inside their tiles', async ({ page }) => {
  await stubPage(page);
  await page.goto('/alerts');
  await expect(page.locator('.metric-chip')).toHaveCount(5);
  await expect(page.locator('.alert-card:not(.sk-card)')).toHaveCount(1);
  await atRest(page);

  const report = await page.locator('.soc-metrics').evaluate(row => {
    const chips = [...row.querySelectorAll<HTMLElement>('.metric-chip')];
    const texts = chips.flatMap(chip => [...chip.querySelectorAll<HTMLElement>('.metric-label, .metric-value')].map(el => {
      const box = chip.getBoundingClientRect();
      // Every line box of the text, so a cut or overflowing line shows up.
      const range = document.createRange();
      range.selectNodeContents(el);
      const lines = [...range.getClientRects()];
      const style = getComputedStyle(el);
      return {
        text: el.textContent!.trim(),
        kind: el.classList.contains('metric-label') ? 'label' : 'value',
        fontSize: style.fontSize,
        textOverflow: style.textOverflow,
        clipped: el.scrollWidth > el.clientWidth + 0.5 || el.scrollHeight > el.clientHeight + 0.5,
        outside: lines.some(r => r.width > 0 && (r.left < box.left - 0.5 || r.right > box.right + 0.5
          || r.top < box.top - 0.5 || r.bottom > box.bottom + 0.5)),
      };
    }));
    const rects = chips.map(c => c.getBoundingClientRect());
    const overlaps = rects.some((a, i) => rects.some((b, j) => j > i
      && a.left < b.right - 0.5 && b.left < a.right - 0.5 && a.top < b.bottom - 0.5 && b.top < a.bottom - 0.5));
    return { texts, overlaps };
  });

  // Every problem at once, so one failure does not hide the others.
  const named = (keep: (t: (typeof report.texts)[number]) => boolean) =>
    report.texts.filter(keep).map(t => `${t.kind} "${t.text}"`);
  expect(named(t => t.clipped), 'cut off').toEqual([]);
  expect(named(t => t.outside), 'outside its tile').toEqual([]);
  expect(named(t => t.textOverflow === 'ellipsis'), 'ellipsis').toEqual([]);
  expect(named(t => t.fontSize !== (t.kind === 'label' ? '10px' : '15px')), 'font size').toEqual([]);
  expect(report.texts.map(t => t.text)).toEqual(expect.arrayContaining([
    'Active Threats', 'Critical Alerts', 'Avg time to take', 'Top Attack', 'Blocked IPs', LONG_RULE,
  ]));
  expect(report.overlaps).toBe(false);

  const sideways = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(sideways).toBeLessThanOrEqual(0);
});
