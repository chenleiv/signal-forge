import { Locator, Page } from '@playwright/test';
import type { AlertEndpoint, AlertSummaryMetrics, ThreatAlert } from '../src/app/shared/models/threat.models';
import { expect, test } from './fixtures';

// EDR-style alert rows on phone, tablet and desktop: captioned cells, sizes,
// no sideways scroll with a 1024-character command line, the command line
// cut on the row and whole in the open row, a hostile command line shown as
// text, absolute date headers, and a poll that adds a new day above an open
// row without moving it.
//
// The alerts list, the summary, /api/stats, the stream ticket and the
// stream socket are stubbed (as in alerts-expanding-rows.e2e.ts). Times are
// built in local time, so the days match the browser's. Boxes are read only
// after the rows' own animations end.

/** threats.service.ts ALERTS_INTERVAL_MS: the alerts poll. */
const ALERTS_INTERVAL_MS = 15_000;

/** A local time `daysAgo` days back, as the server's UTC ISO string. */
const localAt = (daysAgo: number, h: number, m: number, s: number) => {
  const d = new Date();
  d.setDate(d.getDate() - daysAgo);
  d.setHours(h, m, s, 0);
  return d.toISOString();
};

const dayLabel = (iso: string) =>
  new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric', year: 'numeric' }).format(new Date(iso));

const LONG_CMD = '"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoP -W Hidden -Enc '
  + 'SQBFAFgA'.repeat(125);   // longer than the server's 1024 cap: sent cut, flagged
const HOSTILE_CMD = '<img src=x onerror="window.__pwned=1">cmd.exe /c "whoami"';

const endpoint = (command_line: string): AlertEndpoint => ({
  hostname: 'WS-DEV-014', os: 'windows', user: 'CORP\\j.alvarez', simulated: true,
  process: {
    guid: 'p-00000000000000a1', pid: 4120, name: 'powershell.exe', command_line: command_line.slice(0, 1024),
    command_line_truncated: command_line.length > 1024,
    parent_guid: 'p-00000000000000a2', parent_name: 'winword.exe',
  },
});

const alert = (id: string, message: string, created_at: string, extra: Partial<ThreatAlert> = {}): ThreatAlert => ({
  id, source: 'rule', detection_source: 'sigma_rule', type: 'Malware', severity: 'high', ip: '203.0.113.34',
  country: 'Germany', country_code: 'DE', affected_asset: 'Dev Workstation',
  mitre_technique: 'T1059', mitre_tactic: 'Execution', mitre_tactic_id: 'TA0002',
  mitre_technique_name: 'Command and Scripting Interpreter',
  confidence_score: 80, risk_score: 70, message, status: 'new', created_at,
  acknowledged_at: null, owner: null, taken_at: null, event_timeline: [],
  endpoint: endpoint(LONG_CMD),
  ...extra,
});

const FLOOD: Partial<ThreatAlert> = {
  type: 'DDoS', mitre_technique: 'T1498', mitre_tactic: 'Impact', mitre_technique_name: 'Network Denial of Service',
  endpoint: { hostname: 'WEB-01', os: 'windows', user: null, process: null, simulated: true },
};

/** Two days: two rows yesterday, one the day before. */
const BASE: ThreatAlert[] = [
  alert('ALR-1003', 'Long command line', localAt(1, 15, 34, 51)),
  alert('ALR-1002', 'Network flood', localAt(1, 14, 1, 45), FLOOD),
  alert('ALR-1001', 'Hostile command line', localAt(2, 9, 0, 44), { endpoint: endpoint(HOSTILE_CMD) }),
];

const SUMMARY: AlertSummaryMetrics = {
  active_threats: 3, critical_alerts: 0, mttr_min: null, top_attack_type: 'Malware', blocked_indicators: 0,
};

async function stubPage(page: Page, list: () => ThreatAlert[]) {
  await page.route(url => url.pathname === '/api/alerts', route => {
    if (route.request().method() !== 'GET') return route.fallback();
    const all = new URL(route.request().url()).searchParams.get('include_dismissed') === 'true';
    return route.fulfill({ json: all ? list() : list().filter(a => a.status !== 'dismissed') });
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

const rowAtRest = (row: Locator) =>
  row.evaluate(el => Promise.all(el.getAnimations({ subtree: true }).map(a => a.finished.catch(() => undefined))));

async function openAlerts(page: Page, list: () => ThreatAlert[]) {
  await stubPage(page, list);
  await page.goto('/alerts');
  await page.locator('.alert-card:not(.sk-card)').first().waitFor();
  await cardsAtRest(page);
}

const rowFor = (page: Page, message: string) =>
  page.locator('.alert-card:not(.sk-card)', { has: page.locator('.alert-message', { hasText: message }) });
const cellOf = (row: Locator, caption: string) =>
  row.locator('.card-top .cell', { has: row.page().locator('.cell-cap', { hasText: new RegExp(`^${caption}$`) }) });
const size = (l: Locator) => l.evaluate(el => parseFloat(getComputedStyle(el).fontSize));

const isPlainAlertsGet = (url: string) => {
  const u = new URL(url);
  return u.pathname === '/api/alerts' && !u.searchParams.has('include_dismissed');
};

test('captioned cells meet the sizes and nothing scrolls sideways', async ({ page, isMobile }) => {
  await openAlerts(page, () => BASE);
  const row = rowFor(page, 'Long command line');
  const min = isMobile ? 44 : 32;

  for (const cap of await page.locator('.card-top .cell-cap').all()) {
    expect(await size(cap)).toBeGreaterThanOrEqual(12);
  }
  for (const val of await page.locator('.card-top .cell-val').all()) {
    expect(await size(val)).toBeGreaterThanOrEqual(13);
  }
  for (const part of ['.date-header', '.date-count', '.source-chip', '.metric-label', '.filter-label']) {
    expect(await size(page.locator(part).first()), part).toBeGreaterThanOrEqual(12);
  }
  const toggle = (await row.locator('.row-toggle').boundingBox())!;
  expect(toggle.height).toBeGreaterThanOrEqual(min);
  for (const b of await row.locator('.card-bottom .act-btn').all()) {
    expect((await b.boundingBox())!.height).toBeGreaterThanOrEqual(min);
  }

  expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0);
  for (const card of await page.locator('.alert-card:not(.sk-card)').all()) {
    expect(await card.evaluate(el => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
  }
});

test('the command line stays on one line with an ellipsis, and the open row shows all of it', async ({ page }) => {
  await openAlerts(page, () => BASE);
  const row = rowFor(page, 'Long command line');
  const code = cellOf(row, 'Command line').locator('code');
  await expect(code).toHaveCSS('white-space', 'nowrap');
  await expect(code).toHaveCSS('text-overflow', 'ellipsis');
  const lineHeight = await code.evaluate(el => el.getBoundingClientRect().height);
  expect(lineHeight).toBeLessThan(2 * (await size(code)) + 2);   // one line
  expect(await code.evaluate(el => el.scrollWidth > el.clientWidth)).toBe(true);
  await expect(cellOf(row, 'Command line').locator('.sr-only')).toHaveText('(truncated; the full command line is in the details)');

  await row.locator('.row-toggle').click();
  const full = row.locator('.cmd-full');
  await expect(full).toBeVisible();
  await rowAtRest(row);
  expect(await full.textContent()).toBe(LONG_CMD.slice(0, 1024));
  await expect(row.locator('.cmd-note')).toHaveText('The server cut this command line at 1024 characters.');
  const card = (await row.boundingBox())!;
  const box = (await full.boundingBox())!;
  expect(box.x + box.width).toBeLessThanOrEqual(card.x + card.width + 0.5);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0);
});

test('a hostile command line is shown as text and runs nothing', async ({ page }) => {
  await openAlerts(page, () => BASE);
  const row = rowFor(page, 'Hostile command line');
  await expect(cellOf(row, 'Command line').locator('code')).toHaveText(HOSTILE_CMD);
  await row.locator('.row-toggle').click();
  await expect(row.locator('.cmd-full')).toHaveText(HOSTILE_CMD);
  expect(await page.locator('.alerts-list img').count()).toBe(0);
  expect(await page.evaluate(() => (window as { __pwned?: number }).__pwned)).toBeUndefined();
});

test('rows without a process show Hostname, User name and Source IP', async ({ page }) => {
  await openAlerts(page, () => BASE);
  const row = rowFor(page, 'Network flood');
  await expect(cellOf(row, 'Detection').locator('.cell-val')).toHaveText('DDoS on WEB-01');
  await expect(cellOf(row, 'Hostname').locator('.cell-val')).toHaveText('WEB-01');
  await expect(cellOf(row, 'User name').locator('.cell-val')).toHaveText('—');
  await expect(cellOf(row, 'Source IP').locator('.cell-val')).toHaveText('203.0.113.34');
  await expect(cellOf(row, 'Tactic via technique').locator('.cell-val')).toHaveText('Impact via Network Denial of Service');
  await expect(cellOf(row, 'Detect time').locator('.cell-val')).toHaveText('14:01:45');
});

test('the layout follows the width: one line on desktop, stacked on a phone', async ({ page }) => {
  await openAlerts(page, () => BASE);
  const row = rowFor(page, 'Long command line');
  const top = async (caption: string) => (await cellOf(row, caption).boundingBox())!.y;
  const width = page.viewportSize()!.width;
  expect(await top('Detect time')).toBeCloseTo(await top('Severity'), 0);
  if (width > 1024) {
    for (const c of ['Process on host', 'Tactic via technique', 'Command line']) {
      expect(await top(c), c).toBeCloseTo(await top('Severity'), 0);
    }
  } else if (width > 768) {
    expect(await top('Tactic via technique')).toBeCloseTo(await top('Severity'), 0);
    expect(await top('Command line')).toBeGreaterThan(await top('Severity'));
  } else {
    expect(await top('Process on host')).toBeGreaterThan(await top('Severity'));
    expect(await top('Tactic via technique')).toBeGreaterThan(await top('Process on host'));
    expect(await top('Command line')).toBeGreaterThan(await top('Tactic via technique'));
  }
});

test('rows sit under absolute date headers, newest day first', async ({ page }) => {
  await openAlerts(page, () => BASE);
  await expect(page.locator('.date-header .date-label')).toHaveText([dayLabel(BASE[0].created_at), dayLabel(BASE[2].created_at)]);
  await expect(page.getByRole('heading', { level: 2, name: new RegExp(dayLabel(BASE[0].created_at)) })).toBeVisible();
  const groups = page.locator('.date-group');
  await expect(groups.nth(0).locator('.alert-message')).toHaveText(['Long command line', 'Network flood']);
  await expect(groups.nth(1).locator('.alert-message')).toHaveText(['Hostile command line']);
});

test('a poll that adds a new day above an open row keeps it open and in place', async ({ page }) => {
  test.setTimeout(ALERTS_INTERVAL_MS + 30_000);   // waits for one alerts poll
  let list = BASE;
  await openAlerts(page, () => list);
  // The first row: its top is on screen on a phone too, so the list's
  // scroll correction applies (see alerts.ts afterListChange).
  const row = rowFor(page, 'Long command line');
  await row.locator('.row-toggle').click();
  await expect(row.getByRole('region')).toBeVisible();
  await rowAtRest(row);
  const before = (await row.boundingBox())!;

  list = [alert('ALR-1004', 'Today alert', localAt(0, 0, 0, 1)), ...BASE];
  await page.waitForResponse(r => isPlainAlertsGet(r.url()), { timeout: ALERTS_INTERVAL_MS + 5_000 });
  await expect(rowFor(page, 'Today alert')).toHaveCount(1);
  await cardsAtRest(page);
  await expect(page.locator('.date-header')).toHaveCount(3);

  await expect(row.locator('.row-toggle')).toHaveAttribute('aria-expanded', 'true');
  const after = (await row.boundingBox())!;
  expect(Math.abs(after.y - before.y)).toBeLessThan(1);
});
