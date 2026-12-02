import { TestBed } from '@angular/core/testing';
import { HttpRequest, provideHttpClient } from '@angular/common/http';
import { signal } from '@angular/core';
import { DemoSimulatorService, MAX_KEPT_TAKEN } from './demo-simulator.service';
import { AuthService } from './auth';
import { CurrentUser, DENY_REASONS } from '../auth/permissions';
import { AlertStatus, ThreatAlert } from '../../shared/models/threat.models';

/** Demo mode mirrors the server's taken cap (routers/alerts.py,
 *  backend/tests/test_alert_take_cap.py): with 100 alerts taken a new take
 *  is a 409 and nothing is dropped; a takeover, a retake of your own and a
 *  close still work. */

const ANALYST: CurrentUser = { username: 'analyst', display_name: 'Tier 1 Analyst', role: 'analyst' };
const MANAGER: CurrentUser = { username: 'manager', display_name: 'SOC Manager', role: 'manager' };

function alert(id: string, i: number, status: AlertStatus = 'new', owner: string | null = null): ThreatAlert {
  return {
    id, source: 'rule', detection_source: 'sigma_rule', type: 'SQLi', severity: 'high', ip: '203.0.113.5',
    country: 'x', country_code: 'XX', affected_asset: 'x', mitre_technique: 'T1190', confidence_score: 50,
    risk_score: 50, message: id, status, created_at: new Date(Date.UTC(2026, 11, 2, 9, 0, i)).toISOString(),
    acknowledged_at: null, owner, taken_at: null, event_timeline: [],
  };
}

describe('DemoSimulatorService: the taken cap', () => {
  const user = signal<CurrentUser>(ANALYST);
  let sim: DemoSimulatorService;

  beforeEach(() => {
    user.set(ANALYST);
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), { provide: AuthService, useValue: { currentUser: user } }],
    });
    sim = TestBed.inject(DemoSimulatorService);
  });

  const req = (id: string, body: object) => new HttpRequest('PATCH', `/api/alerts/${id}`, body);
  const authorize = (id: string, body: object) => { const r = req(id, body); return sim.authorize(r, r.url); };
  const take = (id: string) => {
    const r = req(id, { status: 'acknowledged' });
    expect(sim.authorize(r, r.url).allowed).toBe(true);
    sim.simulate(r, r.url);
  };
  const FULL = { allowed: false, reason: DENY_REASONS.investigationFull, status: 409 };

  /** 102 alerts on the server; the user takes the first `n` in the browser. */
  function takeFirst(n: number) {
    sim.overlay('/api/alerts', Array.from({ length: 102 }, (_, i) => alert(`A${i}`, i)));
    for (let i = 0; i < n; i++) take(`A${i}`);
  }

  it('refuses the 101st take with a 409 and drops nothing', () => {
    expect(MAX_KEPT_TAKEN).toBe(100);
    takeFirst(100);
    expect(authorize('A100', { status: 'acknowledged' })).toEqual(FULL);
    const list = sim.overlay('/api/alerts', []) as ThreatAlert[];
    expect(list.filter(a => a.status === 'acknowledged')).toHaveLength(100);
    expect(list.some(a => a.id === 'A0')).toBe(true);
  });

  it('allows the 100th take', () => {
    takeFirst(99);
    expect(authorize('A99', { status: 'acknowledged' }).allowed).toBe(true);
  });

  it('allows taking your own alert again and closing at the cap; a close frees a place', () => {
    takeFirst(100);
    expect(authorize('A0', { status: 'acknowledged' }).allowed).toBe(true);
    expect(authorize('A101', { status: 'dismissed', verdict: 'benign' }).allowed).toBe(true);
    const close = req('A0', { status: 'dismissed', verdict: 'benign' });
    sim.simulate(close, close.url);
    expect(authorize('A100', { status: 'acknowledged' }).allowed).toBe(true);
  });

  it('counts alerts the server lists as taken, and allows a lead to take one over', () => {
    sim.overlay('/api/alerts', [
      ...Array.from({ length: 100 }, (_, i) => alert(`S${i}`, i, 'acknowledged', 'analyst')),
      alert('N1', 200),
    ]);
    expect(authorize('N1', { status: 'acknowledged' })).toEqual(FULL);
    user.set(MANAGER);
    expect(authorize('S5', { status: 'acknowledged' }).allowed).toBe(true);
  });
});
