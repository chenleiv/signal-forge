import { TestBed } from '@angular/core/testing';
import { HttpRequest, provideHttpClient } from '@angular/common/http';
import { signal } from '@angular/core';
import { DemoSimulatorService, MAX_UNTAKEN } from './demo-simulator.service';
import { AuthService } from './auth';
import { CurrentUser } from '../auth/permissions';
import { ThreatAlert } from '../../shared/models/threat.models';

/** Demo mode keeps the server's caps: new and closed alerts share one cap of
 *  100, a closed alert counted from its close time, and a kept copy dropped
 *  from a cap takes its local changes with it. */

const ANALYST: CurrentUser = { username: 'analyst', display_name: 'Tier 1 Analyst', role: 'analyst' };

/** Alert n was created n seconds after 09:00. */
function alert(n: number): ThreatAlert {
  return {
    id: `A${n}`, source: 'rule', detection_source: 'sigma_rule', type: 'SQLi', severity: 'high', ip: '203.0.113.5',
    country: 'x', country_code: 'XX', affected_asset: 'x', mitre_technique: 'T1190', confidence_score: 50,
    risk_score: 50, message: `A${n}`, status: 'new', created_at: new Date(Date.UTC(2026, 10, 30, 9, 0, n)).toISOString(),
    acknowledged_at: null, owner: null, taken_at: null, event_timeline: [],
  };
}

/** Alerts from..to, newest first like the server. */
const range = (from: number, to: number) =>
  Array.from({ length: to - from + 1 }, (_, i) => alert(to - i));

describe('DemoSimulatorService: caps like the server', () => {
  let sim: DemoSimulatorService;

  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(Date.UTC(2026, 10, 30, 10, 0, 0)));
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), { provide: AuthService, useValue: { currentUser: signal(ANALYST) } }],
    });
    sim = TestBed.inject(DemoSimulatorService);
  });

  afterEach(() => vi.useRealTimers());

  const patch = (id: string, body: Record<string, unknown>) =>
    sim.simulate(new HttpRequest('PATCH', `/api/alerts/${id}`, body), `/api/alerts/${id}`)!.body as ThreatAlert;
  const take  = (id: string) => patch(id, { status: 'acknowledged' });
  const close = (id: string) => patch(id, { status: 'dismissed', verdict: 'benign', summary: 'done' });
  const all = (server: ThreatAlert[]) => sim.overlay('/api/alerts', server, true) as ThreatAlert[];
  const byId = (list: ThreatAlert[], id: string) => list.find(a => a.id === id);

  it('keeps an old alert closed just now when one new alert arrives, and drops the oldest new one', () => {
    all(range(1, 100));
    close('A1');                                      // the oldest alert, closed now
    // The server never saw the close: it drops A1 for the new A101.
    const later = all(range(2, 101));
    expect(byId(later, 'A1')).toEqual(expect.objectContaining({ status: 'dismissed', verdict: 'benign' }));
    expect(byId(later, 'A2')).toBeUndefined();        // the oldest new alert went, as on the server
    expect(later.filter(a => a.status !== 'acknowledged')).toHaveLength(MAX_UNTAKEN);
  });

  it('drops a closed copy for good once 100 newer new or closed alerts exist', () => {
    all(range(1, 100));
    vi.setSystemTime(new Date(Date.UTC(2026, 10, 30, 9, 1, 0)));   // closed at second 60
    close('A50');
    // 100 alerts created after A50 was closed; the server still lists A50.
    const later = all([...range(61, 160), alert(50)]);
    expect(byId(later, 'A50')).toBeUndefined();
    expect(later).toHaveLength(100);
    // Not back as new when the list has room again while the server still
    // returns it, and gone once the server stops returning it.
    expect(byId(all([...range(62, 160), alert(50)]), 'A50')).toBeUndefined();
    expect(byId(all(range(62, 160)), 'A50')).toBeUndefined();
  });

  it('does not count taken alerts toward the shared cap', () => {
    all(range(1, 100));
    take('A1');
    const later = all(range(2, 101));
    expect(byId(later, 'A1')?.status).toBe('acknowledged');
    expect(later).toHaveLength(101);
  });

  it('takes 101 alerts: the oldest dropped one shows as new again, not taken', () => {
    const server = range(0, 100);
    all(server);
    for (let i = 0; i <= 100; i++) take(`A${i}`);   // A0, the oldest, is dropped at the last take
    const later = all(server);
    expect(byId(later, 'A0')).toEqual(expect.objectContaining({ status: 'new', owner: null }));
    expect(later.filter(a => a.status === 'acknowledged')).toHaveLength(100);
  });
});
