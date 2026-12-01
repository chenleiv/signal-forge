import { TestBed } from '@angular/core/testing';
import { HttpRequest, provideHttpClient } from '@angular/common/http';
import { signal } from '@angular/core';
import { DemoSimulatorService } from './demo-simulator.service';
import { AuthService } from './auth';
import { CurrentUser, DENY_REASONS } from '../auth/permissions';
import { AlertStatus, ThreatAlert } from '../../shared/models/threat.models';

/** Demo mode: the server never receives a demo take or close, so it ages the
 *  alert out like any untaken alert. The simulator keeps its own copy of
 *  every alert taken or closed in the browser until the page reloads. */

const ANALYST: CurrentUser = { username: 'analyst', display_name: 'Tier 1 Analyst', role: 'analyst' };

function alert(id: string, minute: number, status: AlertStatus = 'new'): ThreatAlert {
  const mm = String(minute).padStart(2, '0');
  return {
    id, source: 'rule', detection_source: 'sigma_rule', type: 'SQLi', severity: 'high', ip: '203.0.113.5',
    country: 'x', country_code: 'XX', affected_asset: 'x', mitre_technique: 'T1190', confidence_score: 50,
    risk_score: 50, message: id, status, created_at: `2026-11-30T09:${mm}:00Z`, acknowledged_at: null,
    owner: null, taken_at: null, event_timeline: [],
  };
}

/** Server lists are newest first, like alerts_store. */
const newestFirst = (list: ThreatAlert[]) =>
  [...list].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));

describe('DemoSimulatorService: kept copies of taken and closed alerts', () => {
  let sim: DemoSimulatorService;

  function setup() {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), { provide: AuthService, useValue: { currentUser: signal(ANALYST) } }],
    });
    sim = TestBed.inject(DemoSimulatorService);
  }

  beforeEach(setup);

  const patch = (id: string, body: Record<string, unknown>) =>
    sim.simulate(new HttpRequest('PATCH', `/api/alerts/${id}`, body), `/api/alerts/${id}`)!.body as ThreatAlert;
  const take  = (id: string) => patch(id, { status: 'acknowledged' });
  const close = (id: string, summary = 'done') => patch(id, { status: 'dismissed', verdict: 'benign', summary });
  const active = (server: ThreatAlert[]) => sim.overlay('/api/alerts', server) as ThreatAlert[];
  const all    = (server: ThreatAlert[]) => sim.overlay('/api/alerts', server, true) as ThreatAlert[];
  const ids = (list: ThreatAlert[]) => list.map(a => a.id);
  const counts = (list: ThreatAlert[]) => ({
    main:          list.filter(a => a.status === 'new').length,
    investigation: list.filter(a => a.status === 'acknowledged').length,
    closed:        list.filter(a => a.status === 'dismissed').length,
  });

  it('keeps a taken alert in the list after the server stops returning it', () => {
    active([alert('A3', 3), alert('A2', 2), alert('A1', 1)]);
    take('A1');

    // Newer alerts pushed A1 out of the server list.
    const later = active([alert('A5', 5), alert('A4', 4), alert('A3', 3)]);
    const kept = later.find(a => a.id === 'A1');
    expect(kept).toEqual(expect.objectContaining({ status: 'acknowledged', owner: 'analyst' }));
    expect(counts(later)).toEqual({ main: 3, investigation: 1, closed: 0 });
  });

  it('keeps a closed alert for the Closed tab after the server stops returning it', () => {
    all([alert('A2', 2), alert('A1', 1)]);
    close('A1', 'blocked at the edge');

    const server = [alert('A4', 4), alert('A3', 3)];
    expect(ids(active(server))).toEqual(['A4', 'A3']);
    const withClosed = all(server);
    expect(withClosed.find(a => a.id === 'A1')).toEqual(expect.objectContaining({
      status: 'dismissed', verdict: 'benign', summary: 'blocked at the edge', closed_by: 'analyst',
    }));
    expect(counts(withClosed)).toEqual({ main: 2, investigation: 0, closed: 1 });
  });

  it('uses the kept copy over the server copy while both exist, without a duplicate', () => {
    active([alert('A2', 2), alert('A1', 1)]);
    take('A1');
    const list = active([alert('A2', 2), alert('A1', 1)]);
    expect(ids(list)).toEqual(['A2', 'A1']);
    expect(list[1].status).toBe('acknowledged');
  });

  it('places kept alerts among server alerts by creation time, newest first', () => {
    active([alert('A3', 3), alert('A2', 2), alert('A1', 1)]);
    take('A2');
    // A2 is gone from the server list, but A3 (newer) and A1 (older) are not.
    expect(ids(active([alert('A4', 4), alert('A3', 3), alert('A1', 1)]))).toEqual(['A4', 'A3', 'A2', 'A1']);
  });

  it('moves a taken alert from Investigation to Closed when it is closed', () => {
    all([alert('A1', 1)]);
    take('A1');
    close('A1');
    const later = all([alert('A2', 2)]);
    expect(counts(later)).toEqual({ main: 1, investigation: 0, closed: 1 });
    expect(ids(active([alert('A2', 2)]))).toEqual(['A2']);
  });

  it('keeps the server rules for a kept alert: 409 on one closed here', () => {
    all([alert('A1', 1)]);
    close('A1');
    active([alert('A2', 2)]);
    const r = new HttpRequest('PATCH', '/api/alerts/A1', { status: 'acknowledged' });
    expect(sim.authorize(r, r.url)).toEqual({ allowed: false, reason: DENY_REASONS.alertClosed, status: 409 });
  });

  it('keeps at most 100 taken alerts: the oldest goes, never the one just taken', () => {
    // T0 is the oldest-created, T101 the newest.
    const server = newestFirst(Array.from({ length: 102 }, (_, i) => ({
      ...alert(`T${i}`, 0), created_at: new Date(Date.UTC(2026, 10, 30, 9, 0, i)).toISOString(),
    })));
    active(server);
    // Take the oldest-created alert last, so the cap must spare it.
    for (let i = 1; i <= 100; i++) take(`T${i}`);
    take('T0');

    const later = active([]);
    expect(later).toHaveLength(100);
    expect(ids(later)).toContain('T0');
    expect(ids(later)).not.toContain('T1');
  });

  it('keeps at most 100 closed alerts: the one closed longest ago goes', () => {
    vi.useFakeTimers();
    try {
      const server = Array.from({ length: 101 }, (_, i) => alert(`C${i}`, 0));
      all(server);
      server.forEach((a, i) => {
        vi.setSystemTime(new Date(Date.UTC(2026, 10, 30, 10, 0, i)));
        close(a.id);
      });
      const later = all([]);
      expect(later).toHaveLength(100);
      expect(ids(later)).not.toContain('C0');
      expect(ids(later)).toContain('C100');
    } finally {
      vi.useRealTimers();
    }
  });

  it('clears every kept copy on a reload (a new service instance)', () => {
    all([alert('A2', 2), alert('A1', 1)]);
    take('A1');
    close('A2');

    TestBed.resetTestingModule();
    setup();
    const server = [alert('A3', 3)];
    expect(ids(all(server))).toEqual(['A3']);
    expect(counts(all(server))).toEqual({ main: 1, investigation: 0, closed: 0 });
  });
});
