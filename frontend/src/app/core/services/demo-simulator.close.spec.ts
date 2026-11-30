import { TestBed } from '@angular/core/testing';
import { HttpRequest, provideHttpClient } from '@angular/common/http';
import { signal } from '@angular/core';
import { DemoSimulatorService } from './demo-simulator.service';
import { AuthService } from './auth';
import { CurrentUser, DENY_REASONS } from '../auth/permissions';
import { AlertStatus, ThreatAlert } from '../../shared/models/threat.models';

/** Demo mode: Close with a verdict is simulated in the browser with the same
 *  rules and the same effect as the server (backend/routers/alerts.py,
 *  schemas.AlertPatch), and a reload (a new service) clears it. */

const ANALYST: CurrentUser = { username: 'analyst', display_name: 'Tier 1 Analyst', role: 'analyst' };
const MANAGER: CurrentUser = { username: 'manager', display_name: 'SOC Manager', role: 'manager' };
const ADMIN: CurrentUser = { username: 'admin', display_name: 'Admin', role: 'admin' };

function alert(id: string, status: AlertStatus, owner: string | null): ThreatAlert {
  return {
    id, source: 'rule', detection_source: 'sigma_rule', type: 'SQLi', severity: 'high', ip: '203.0.113.5',
    country: 'x', country_code: 'XX', affected_asset: 'x', mitre_technique: 'T1190', confidence_score: 50,
    risk_score: 50, message: id, status, created_at: '2026-11-30T09:00:00Z',
    acknowledged_at: owner ? '2026-11-30T09:05:00Z' : null, owner, taken_at: null, event_timeline: [],
  };
}

const SERVER_LIST = () => [
  alert('A-NEW', 'new', null),
  alert('A-MINE', 'acknowledged', 'analyst'),
  alert('A-OTHER', 'acknowledged', 'someone'),
  alert('A-CLOSED', 'dismissed', null),
];

describe('DemoSimulatorService: close an alert with a verdict', () => {
  let sim: DemoSimulatorService;
  const user = signal<CurrentUser | null>(ANALYST);

  const setup = () => {
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), { provide: AuthService, useValue: { currentUser: user } }],
    });
    sim = TestBed.inject(DemoSimulatorService);
    sim.overlay('/api/alerts', SERVER_LIST(), true);
  };

  beforeEach(() => {
    user.set(ANALYST);
    setup();
  });

  const req = (id: string, body: Record<string, unknown>) => new HttpRequest('PATCH', `/api/alerts/${id}`, body);
  const close = (id: string, body: Record<string, unknown>) => {
    const r = req(id, body);
    const decision = sim.authorize(r, r.url);
    expect(decision.allowed).toBe(true);
    return sim.simulate(r, r.url)!.body as ThreatAlert;
  };

  it('stores the verdict, the trimmed summary, the demo user and the time', () => {
    const out = close('A-NEW', { status: 'dismissed', verdict: 'false_positive', summary: '  Known scanner  ' });
    expect(out.status).toBe('dismissed');
    expect(out.verdict).toBe('false_positive');
    expect(out.summary).toBe('Known scanner');
    expect(out.closed_by).toBe('analyst');
    expect(Number.isNaN(Date.parse(out.closed_at!))).toBe(false);
  });

  it('stores a blank summary as null, and a close without a verdict as no verdict', () => {
    expect(close('A-NEW', { status: 'dismissed', verdict: 'benign', summary: '   ' }).summary).toBeNull();
    setup();
    const out = close('A-NEW', { status: 'dismissed' });
    expect([out.verdict, out.summary, out.closed_by]).toEqual([null, null, 'analyst']);
  });

  it('lists the closed alert with its verdict only when dismissed alerts are asked for', () => {
    close('A-MINE', { status: 'dismissed', verdict: 'true_positive', summary: 'Escalated' });
    const active = sim.overlay('/api/alerts', SERVER_LIST()) as ThreatAlert[];
    expect(active.map(a => a.id)).not.toContain('A-MINE');
    const all = sim.overlay('/api/alerts', SERVER_LIST(), true) as ThreatAlert[];
    expect(all.find(a => a.id === 'A-MINE')).toEqual(expect.objectContaining({
      status: 'dismissed', verdict: 'true_positive', summary: 'Escalated', closed_by: 'analyst', owner: 'analyst',
    }));
  });

  it('is cleared on reload', () => {
    close('A-NEW', { status: 'dismissed', verdict: 'benign' });
    setup();   // a reload builds a new service
    const all = sim.overlay('/api/alerts', SERVER_LIST(), true) as ThreatAlert[];
    expect(all.find(a => a.id === 'A-NEW')!.status).toBe('new');
  });

  it('refuses an analyst on an alert someone else owns (403)', () => {
    const r = req('A-OTHER', { status: 'dismissed', verdict: 'benign' });
    expect(sim.authorize(r, r.url)).toEqual({ allowed: false, reason: DENY_REASONS.alertOwner });
  });

  it('lets a manager and an admin close someone else\'s alert, recording who closed it', () => {
    for (const lead of [MANAGER, ADMIN]) {
      user.set(lead);
      setup();
      const out = close('A-OTHER', { status: 'dismissed', verdict: 'true_positive' });
      expect([out.owner, out.closed_by]).toEqual(['someone', lead.username]);
    }
  });

  it('answers 409 for a closed alert, for every role', () => {
    for (const u of [ANALYST, MANAGER, ADMIN]) {
      user.set(u);
      const r = req('A-CLOSED', { status: 'dismissed', verdict: 'benign' });
      expect(sim.authorize(r, r.url)).toEqual({ allowed: false, reason: DENY_REASONS.alertClosed, status: 409 });
    }
  });

  it.each([
    [{ status: 'acknowledged', verdict: 'benign' }, 'only with status dismissed'],
    [{ status: 'acknowledged', summary: 'x' }, 'only with status dismissed'],
    [{ status: 'dismissed', verdict: 'malicious' }, 'verdict must be one of'],
    [{ status: 'dismissed', verdict: 'benign', summary: 'x'.repeat(281) }, 'limited to 280'],
    [{ status: 'dismissed', verdict: 'benign', summary: 'a\nb' }, 'control characters'],
    [{ status: 'dismissed', verdict: 'benign', summary: 'a‮b' }, 'control characters'],
    [{ status: 'dismissed', verdict: 'benign', summary: 42 }, 'must be a string'],
  ])('answers 422 for an invalid body %j, before the owner check', (body, reason) => {
    // A-OTHER would be a 403; the body is checked first, like the server.
    const r = req('A-OTHER', body);
    const d = sim.authorize(r, r.url);
    expect(d.allowed).toBe(false);
    if (!d.allowed) {
      expect(d.status).toBe(422);
      expect(d.reason).toContain(reason);
    }
  });

  it('accepts 280 emoji: the limit counts code points, as the server does', () => {
    const r = req('A-NEW', { status: 'dismissed', verdict: 'benign', summary: '\u{1F600}'.repeat(280) });
    expect(sim.authorize(r, r.url).allowed).toBe(true);
  });
});
