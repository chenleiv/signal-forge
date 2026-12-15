import { TestBed } from '@angular/core/testing';
import { HttpRequest, provideHttpClient } from '@angular/common/http';
import { signal } from '@angular/core';
import { DemoSimulatorService } from './demo-simulator.service';
import { AuthService } from './auth';
import { CurrentUser, DENY_REASONS } from '../auth/permissions';
import { Incident, IncidentStatus } from '../../shared/models/threat.models';

/** Demo mode: closing a case with a verdict is simulated in the browser with
 *  the server's rules and effect (backend/routers/incidents.py,
 *  schemas.IncidentPatch), and a reload (a new service) clears it. */

const ANALYST: CurrentUser = { username: 'analyst', display_name: 'Tier 1 Analyst', role: 'analyst' };
const OTHER: CurrentUser = { username: 'other', display_name: 'Other Analyst', role: 'analyst' };
const MANAGER: CurrentUser = { username: 'manager', display_name: 'SOC Manager', role: 'manager' };

function incident(id: string, status: IncidentStatus, assigned_to: string | null, extra: Partial<Incident> = {}): Incident {
  return {
    id, title: id, severity: 'high', status, attack_type: 'SQLi', source_ip: '203.0.113.7', source_region: 'US',
    event_count: 3, assigned_to, created_at: '2026-12-01T09:00:00Z', updated_at: '2026-12-01T09:00:00Z',
    mitre_tags: [], notes: [], completed_tasks: [], ...extra,
  };
}

const SERVER_LIST = () => [
  incident('INC-OPEN', 'open', 'analyst'),
  incident('INC-CLOSED', 'closed', 'analyst', {
    verdict: 'false_positive', summary: 'Known scanner', closed_by: 'analyst', closed_at: '2026-12-01T10:00:00Z',
  }),
  incident('INC-OLD', 'closed', 'analyst'),   // closed before verdicts were recorded
];

describe('DemoSimulatorService: close a case with a verdict', () => {
  let sim: DemoSimulatorService;
  const user = signal<CurrentUser | null>(ANALYST);

  const setup = () => {
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), { provide: AuthService, useValue: { currentUser: user } }],
    });
    sim = TestBed.inject(DemoSimulatorService);
    sim.overlay('/api/incidents', SERVER_LIST());
  };
  const patch = (id: string, body: Record<string, unknown>) => {
    const req = new HttpRequest('PATCH', `/api/incidents/${id}`, body);
    const path = `/api/incidents/${id}`;
    const decision = sim.authorize(req, path);
    return { decision, result: decision.allowed ? (sim.simulate(req, path)?.body as Incident) : null };
  };
  const listed = (id: string) => (sim.overlay('/api/incidents', SERVER_LIST()) as Incident[]).find(i => i.id === id)!;

  beforeEach(() => {
    user.set(ANALYST);
    setup();
  });

  it('stores the verdict, trimmed summary, closer and time, and lists them', () => {
    const { decision, result } = patch('INC-OPEN', {
      status: 'closed', verdict: 'true_positive', summary: '  Blocked at WAF  ', expected_status: 'open',
    });
    expect(decision.allowed).toBe(true);
    expect(result).toMatchObject({ status: 'closed', verdict: 'true_positive', summary: 'Blocked at WAF', closed_by: 'analyst' });
    expect(Date.parse(result!.closed_at!)).not.toBeNaN();
    expect(listed('INC-OPEN')).toMatchObject({ verdict: 'true_positive', summary: 'Blocked at WAF' });
  });

  it('stores a blank summary as null', () => {
    expect(patch('INC-OPEN', { status: 'closed', verdict: 'benign', summary: '   ' }).result!.summary).toBeNull();
  });

  it('answers 422 for an invalid body before anything else, even on an unknown case', () => {
    for (const body of [
      { status: 'investigating', verdict: 'benign' },
      { status: 'closed', verdict: 'maybe' },
      { status: 'closed', summary: 'x'.repeat(281) },
      { status: 'closed', summary: 'bad‮text' },
      { status: 'closed', expected_status: 'done' },
    ]) {
      expect(patch('INC-NOPE', body).decision).toMatchObject({ allowed: false, status: 422 });
    }
    user.set(OTHER);
    expect(patch('INC-OPEN', { status: 'closed', verdict: 'maybe' }).decision).toMatchObject({ status: 422 });
  });

  it('counts the summary in code points and allows the zero width joiner', () => {
    expect(patch('INC-OPEN', { status: 'closed', verdict: 'benign', summary: '\u{1F600}'.repeat(280) }).decision.allowed).toBe(true);
    setup();
    expect(patch('INC-OPEN', { status: 'closed', verdict: 'benign', summary: 'a‍b' }).decision.allowed).toBe(true);
  });

  it('refuses a non-assignee analyst (403) before any conflict', () => {
    user.set(OTHER);
    const { decision } = patch('INC-CLOSED', { status: 'closed', verdict: 'benign', expected_status: 'open' });
    expect(decision).toEqual({ allowed: false, reason: DENY_REASONS.work });
  });

  it('answers 409 for a closed case and for a stale expected status', () => {
    expect(patch('INC-CLOSED', { status: 'closed', verdict: 'benign' }).decision)
      .toEqual({ allowed: false, reason: DENY_REASONS.caseClosed, status: 409 });
    expect(patch('INC-OPEN', { status: 'closed', verdict: 'benign', expected_status: 'contained' }).decision)
      .toEqual({ allowed: false, reason: DENY_REASONS.caseStatusChanged, status: 409 });
    user.set(MANAGER);
    expect(patch('INC-CLOSED', { status: 'closed', verdict: 'benign' }).decision).toMatchObject({ status: 409 });
  });

  it('lets a manager close someone else\'s case', () => {
    user.set(MANAGER);
    expect(patch('INC-OPEN', { status: 'closed', verdict: 'benign' }).result!.closed_by).toBe('manager');
  });

  it('a reopen clears the verdict and keeps it as the server\'s note', () => {
    const { result } = patch('INC-CLOSED', { status: 'investigating', expected_status: 'closed' });
    expect(result).toMatchObject({ status: 'investigating', verdict: null, summary: null, closed_by: null, closed_at: null });
    expect(result!.notes).toHaveLength(1);
    expect(result!.notes[0]).toMatchObject({
      author: 'analyst',
      text: 'Reopened. Previous verdict: False positive. Closed by analyst at 2026-12-01T10:00:00Z. Summary: Known scanner',
    });
  });

  it('a reopen of a case closed before verdicts adds no note', () => {
    expect(patch('INC-OLD', { status: 'open' }).result!.notes).toEqual([]);
  });

  it('an assignment on a closed case keeps its verdict', () => {
    user.set(MANAGER);
    expect(patch('INC-CLOSED', { assigned_to: 'other' }).result).toMatchObject({ verdict: 'false_positive', status: 'closed' });
  });

  it('a reload clears the simulated close', () => {
    patch('INC-OPEN', { status: 'closed', verdict: 'benign' });
    setup();
    expect(listed('INC-OPEN')).toMatchObject({ status: 'open' });
    expect(listed('INC-OPEN').verdict).toBeUndefined();
  });
});
