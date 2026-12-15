import { TestBed } from '@angular/core/testing';
import { HttpRequest, provideHttpClient } from '@angular/common/http';
import { signal } from '@angular/core';
import matrix from '../../../../../testing/permission-matrix.json';
import { DemoSimulatorService } from '../services/demo-simulator.service';
import { AuthService } from '../services/auth';
import { CurrentUser } from './permissions';
import { Incident, ThreatAlert, UserSummary } from '../../shared/models/threat.models';

/**
 * The shared RBAC permission matrix (testing/permission-matrix.json) run
 * through the client-side check that gates the demo simulator and mirrors
 * the UI. The backend runs the same file against the real API
 * (backend/tests/test_permission_matrix.py), so client and server cannot
 * silently diverge.
 */

type Case = (typeof matrix.cases)[number];

// Same people as backend/tests/test_permission_matrix.py. A manager's "other"
// is an analyst, so "reset user password" exercises the one reset they may do.
const PEOPLE: Record<string, { self: CurrentUser; other: string; third: string }> = {
  analyst: { self: { username: 'alice', display_name: 'Alice Chen', role: 'analyst' }, other: 'bob',   third: 'admin' },
  manager: { self: { username: 'mira',  display_name: 'Mira Cohen', role: 'manager' }, other: 'alice', third: 'bob' },
  admin:   { self: { username: 'admin', display_name: 'Sarah Kim', role: 'admin' },   other: 'bob',   third: 'alice' },
};

const USERS: UserSummary[] = [
  { username: 'admin', display_name: 'Sarah Kim',    role: 'admin' },
  { username: 'mira',  display_name: 'Mira Cohen',   role: 'manager' },
  { username: 'alice', display_name: 'Alice Chen',   role: 'analyst' },
  { username: 'bob',   display_name: 'Bob Martinez', role: 'analyst' },
];

function fill<T>(value: T, names: Record<string, string>): T {
  if (typeof value === 'string') {
    return Object.entries(names).reduce((s, [k, v]) => s.split(`{${k}}`).join(v), value as string) as T;
  }
  if (Array.isArray(value)) return value.map(v => fill(v, names)) as T;
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, fill(v, names)])) as T;
  }
  return value;
}

describe('permission matrix (shared with the backend)', () => {
  const user = signal<CurrentUser | null>(null);
  let sim: DemoSimulatorService;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), { provide: AuthService, useValue: { currentUser: user } }],
    });
    sim = TestBed.inject(DemoSimulatorService);
  });

  it('covers every role for every action', () => {
    const roles = new Map<string, Set<string>>();
    for (const c of matrix.cases) {
      const key = `${c.action}|${c.owner}`;
      roles.set(key, (roles.get(key) ?? new Set()).add(c.role));
    }
    for (const set of roles.values()) expect([...set].sort()).toEqual(['admin', 'analyst', 'manager']);
  });

  it.each(matrix.cases.map((c: Case) => [`${c.role}: ${c.action}${c.owner ? ` [${c.owner}]` : ''}`, c]))(
    '%s',
    (_name, c) => {
      const people = PEOPLE[c.role];
      const owner = { self: people.self.username, other: people.other, none: null }[c.owner ?? 'none'] ?? null;
      user.set(people.self);
      sim.overlay('/api/users', USERS);  // the simulator learns targets' roles from the users list
      // A case's incident_status (closed) sets the incident's status, as the backend runner does.
      const incidentStatus = ('incident_status' in c ? c.incident_status : undefined) ?? 'open';
      sim.overlay('/api/incidents', [{
        id: 'INC-M001', title: 'm', severity: 'high', status: incidentStatus, attack_type: 'SQLi',
        source_region: 'US', event_count: 1, assigned_to: owner, created_at: 'x', updated_at: 'x',
        mitre_tags: [], notes: [], completed_tasks: [],
      } as Incident]);
      sim.overlay('/api/hunts', [{ id: 'h1', name: 'h', query: {}, created_at: 'x', result_count: 0, created_by: owner }]);
      // The alert: new when there is no owner, else taken by the owner (as in
      // the backend fixture); a case's alert_status (dismissed) overrides it.
      const alertStatus = ('alert_status' in c ? c.alert_status : undefined) ?? (owner ? 'acknowledged' : 'new');
      const matrixAlert = (id: string, status: string, by: string | null) => ({
        id, source: 'rule', detection_source: 'sigma_rule', type: 'SQLi', severity: 'high', ip: '9.9.9.9',
        country: 'x', country_code: 'XX', affected_asset: 'x', mitre_technique: 'T1190', confidence_score: 50,
        risk_score: 50, message: 'matrix alert', status, created_at: 'x',
        acknowledged_at: null, owner: by, event_timeline: [],
      } as ThreatAlert);
      // taken_alerts: taken in all, the fixture alert included when it is taken.
      const fillers = (('taken_alerts' in c ? c.taken_alerts : undefined) ?? 0) - (owner ? 1 : 0);
      sim.overlay('/api/alerts', [
        matrixAlert('ALT-1', alertStatus, owner),
        ...Array.from({ length: Math.max(0, fillers) }, (_, i) => matrixAlert(`ALT-T${i}`, 'acknowledged', people.third)),
      ]);
      const names = {
        self: people.self.username, other: people.other, third: people.third, self_password: 'unused-client-side',
        incident: 'INC-M001', alert: 'ALT-1', rule: 'r1', hunt: 'h1', ip: '8.8.8.8',
      };
      const path = fill(c.path, names);
      const req = new HttpRequest(c.method as 'POST', path, fill(c.body, names));

      const decision = sim.authorize(req, path);
      expect(decision.allowed).toBe(c.expect === 'allow');
      // A conflict is a 409; a deny is a 403 (no status).
      if (c.expect === 'conflict') expect(decision.allowed === false && decision.status).toBe(409);
      if (c.expect === 'deny') expect(decision.allowed === false && decision.status).toBeUndefined();
    },
  );
});
