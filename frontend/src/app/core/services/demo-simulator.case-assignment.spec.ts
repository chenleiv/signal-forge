import { TestBed } from '@angular/core/testing';
import { HttpRequest, provideHttpClient } from '@angular/common/http';
import { signal } from '@angular/core';
import { DemoSimulatorService } from './demo-simulator.service';
import { AuthService } from './auth';
import { CurrentUser, DENY_REASONS } from '../auth/permissions';
import { Incident, IncidentStatus } from '../../shared/models/threat.models';

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };
const MIRA: CurrentUser = { username: 'mira', display_name: 'Mira Patel', role: 'manager' };

function incident(id: string, assigned_to: string | null, status: IncidentStatus = 'open'): Incident {
  return {
    id, title: 't', severity: 'high', status, attack_type: 'SQLi',
    source_region: 'US', event_count: 1, assigned_to, created_at: 'x', updated_at: 'x',
    mitre_tags: [], notes: [], completed_tasks: [],
  } as Incident;
}

/** Demo mode answers case assignment like the server: 422, then 403, then
 *  409 (expected_assignee, closed case), and keeps the change in the browser. */
describe('DemoSimulatorService: case assignment', () => {
  let sim: DemoSimulatorService;
  const user = signal<CurrentUser | null>(ALICE);

  beforeEach(() => {
    user.set(ALICE);
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), { provide: AuthService, useValue: { currentUser: user } }],
    });
    sim = TestBed.inject(DemoSimulatorService);
    sim.overlay('/api/incidents', [
      incident('INC-1', 'bob'), incident('INC-2', 'alice'), incident('INC-3', null),
      incident('INC-4', 'alice', 'closed'),
    ]);
  });

  const patch = (id: string, body: unknown) => new HttpRequest('PATCH', `/api/incidents/${id}`, body);
  const authorize = (id: string, body: unknown) => { const r = patch(id, body); return sim.authorize(r, r.url); };

  it('an analyst releases their own open case; the release is kept', () => {
    expect(authorize('INC-2', { assigned_to: null, expected_assignee: 'alice' }).allowed).toBe(true);
    const r = patch('INC-2', { assigned_to: null, expected_assignee: 'alice' });
    const res = sim.simulate(r, r.url);
    expect((res!.body as Incident).assigned_to).toBeNull();
    // Now unassigned: the analyst may take it again.
    expect(authorize('INC-2', { assigned_to: 'alice', expected_assignee: null }).allowed).toBe(true);
  });

  it('a stale expected_assignee is a 409', () => {
    expect(authorize('INC-1', { assigned_to: null, expected_assignee: 'alice' }))
      .toEqual({ allowed: false, reason: DENY_REASONS.assign });            // 403 first for an analyst
    user.set(MIRA);
    expect(authorize('INC-1', { assigned_to: 'mira', expected_assignee: null }))
      .toEqual({ allowed: false, reason: DENY_REASONS.caseAssigneeChanged, status: 409 });
  });

  it('an analyst cannot release a closed case (409); a manager can', () => {
    expect(authorize('INC-4', { assigned_to: null })).toEqual({ allowed: false, reason: DENY_REASONS.caseClosed, status: 409 });
    user.set(MIRA);
    expect(authorize('INC-4', { assigned_to: null }).allowed).toBe(true);
  });

  it('an invalid expected_assignee is a 422 before the case is looked up', () => {
    expect(authorize('INC-NOPE', { assigned_to: 'alice', expected_assignee: 42 }))
      .toMatchObject({ allowed: false, status: 422 });
  });
});
