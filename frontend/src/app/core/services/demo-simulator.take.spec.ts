import { TestBed } from '@angular/core/testing';
import { HttpRequest, provideHttpClient } from '@angular/common/http';
import { signal } from '@angular/core';
import { DemoSimulatorService } from './demo-simulator.service';
import { AuthService } from './auth';
import { CurrentUser, DENY_REASONS } from '../auth/permissions';
import { AlertStatus, ThreatAlert } from '../../shared/models/threat.models';

/** Demo mode: Take is simulated in the browser with the same rules and the
 *  same effect as the server (backend/routers/alerts.py). */

const ANALYST: CurrentUser = { username: 'analyst', display_name: 'Tier 1 Analyst', role: 'analyst' };
const MANAGER: CurrentUser = { username: 'manager', display_name: 'SOC Manager', role: 'manager' };

function alert(id: string, status: AlertStatus, owner: string | null, acknowledged_at: string | null = null): ThreatAlert {
  return {
    id, source: 'rule', detection_source: 'sigma_rule', type: 'SQLi', severity: 'high', ip: '203.0.113.5',
    country: 'x', country_code: 'XX', affected_asset: 'x', mitre_technique: 'T1190', confidence_score: 50,
    risk_score: 50, message: id, status, created_at: '2026-11-30T09:00:00Z', acknowledged_at, owner,
    taken_at: acknowledged_at, event_timeline: [],
  };
}

describe('DemoSimulatorService: take an alert', () => {
  let sim: DemoSimulatorService;
  const user = signal<CurrentUser | null>(ANALYST);
  const FIRST_TAKE = '2026-11-30T09:05:00Z';

  beforeEach(() => {
    user.set(ANALYST);
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), { provide: AuthService, useValue: { currentUser: user } }],
    });
    sim = TestBed.inject(DemoSimulatorService);
    sim.overlay('/api/alerts', [
      alert('A-NEW', 'new', null),
      alert('A-OTHER', 'acknowledged', 'someone', FIRST_TAKE),
      alert('A-CLOSED', 'dismissed', null),
    ], true);
  });

  const patch = (id: string, status: string) => new HttpRequest('PATCH', `/api/alerts/${id}`, { status });
  const take = (id: string) => sim.simulate(patch(id, 'acknowledged'), `/api/alerts/${id}`)!.body as ThreatAlert;

  it('records the demo user as the owner, with the take time', () => {
    const r = patch('A-NEW', 'acknowledged');
    expect(sim.authorize(r, r.url).allowed).toBe(true);
    const out = take('A-NEW');
    expect(out.status).toBe('acknowledged');
    expect(out.owner).toBe('analyst');
    expect(out.taken_at).toBeTruthy();
    expect(out.acknowledged_at).toBe(out.taken_at);
  });

  it('keeps the take after the list is fetched again, and clears nothing else', () => {
    take('A-NEW');
    const list = sim.overlay('/api/alerts', [alert('A-NEW', 'new', null)]) as ThreatAlert[];
    expect(list[0].owner).toBe('analyst');
    expect(list[0].status).toBe('acknowledged');
  });

  it('refuses an analyst on an alert someone else owns (403, as the server)', () => {
    for (const status of ['acknowledged', 'dismissed']) {
      const r = patch('A-OTHER', status);
      expect(sim.authorize(r, r.url)).toEqual({ allowed: false, reason: DENY_REASONS.alertOwner });
    }
  });

  it('lets a manager take over, keeping the first take time', () => {
    user.set(MANAGER);
    const r = patch('A-OTHER', 'acknowledged');
    expect(sim.authorize(r, r.url).allowed).toBe(true);
    const out = take('A-OTHER');
    expect(out.owner).toBe('manager');
    expect(out.acknowledged_at).toBe(FIRST_TAKE);
    expect(out.taken_at).not.toBe(FIRST_TAKE);
  });

  it('answers 409 for a closed alert, as the server', () => {
    user.set(MANAGER);
    const r = patch('A-CLOSED', 'acknowledged');
    expect(sim.authorize(r, r.url)).toEqual({ allowed: false, reason: DENY_REASONS.alertClosed, status: 409 });
  });

  it('changes nothing when the owner takes their own alert again', () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date('2026-11-30T10:00:00Z'));
      const first = take('A-NEW');
      vi.setSystemTime(new Date('2026-11-30T10:30:00Z'));
      const again = take('A-NEW');
      expect(again.taken_at).toBe(first.taken_at);
    } finally {
      vi.useRealTimers();
    }
  });
});
