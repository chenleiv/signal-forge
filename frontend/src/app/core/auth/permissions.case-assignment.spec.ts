import {
  CurrentUser,
  DENY_REASONS,
  canPatchIncident,
  canReleaseIncident,
  canTakeIncident,
  canTakeOverIncident,
  checkIncidentPatchBody,
} from './permissions';
import { IncidentStatus } from '../../shared/models/threat.models';

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };
const MIRA: CurrentUser = { username: 'mira', display_name: 'Mira Patel', role: 'manager' };
const inc = (assigned_to: string | null, status: IncidentStatus = 'open') => ({ assigned_to, status });

// Mirror of backend/tests/test_incident_assignment.py: Take, Take over,
// Release, expected_assignee and the closed-case rule.
describe('case assignment permissions', () => {
  it('Take: unassigned only; an analyst not on a closed case (409)', () => {
    expect(canTakeIncident(ALICE, inc(null)).allowed).toBe(true);
    expect(canTakeIncident(ALICE, inc('bob')).allowed).toBe(false);
    expect(canTakeIncident(ALICE, inc(null, 'closed'))).toEqual({ allowed: false, reason: DENY_REASONS.caseClosed, status: 409 });
    expect(canTakeIncident(MIRA, inc(null, 'closed')).allowed).toBe(true);
  });

  it('Take over: managers and admins, on a case someone else holds', () => {
    expect(canTakeOverIncident(MIRA, inc('bob')).allowed).toBe(true);
    expect(canTakeOverIncident(MIRA, inc('mira')).allowed).toBe(false);
    expect(canTakeOverIncident(MIRA, inc(null)).allowed).toBe(false);
    expect(canTakeOverIncident(ALICE, inc('bob'))).toEqual({ allowed: false, reason: DENY_REASONS.assign });
  });

  it('Release: the analyst assignee while open; managers and admins any time', () => {
    expect(canReleaseIncident(ALICE, inc('alice')).allowed).toBe(true);
    expect(canReleaseIncident(ALICE, inc('bob'))).toEqual({ allowed: false, reason: DENY_REASONS.assign });
    expect(canReleaseIncident(ALICE, inc(null)).allowed).toBe(false);
    expect(canReleaseIncident(ALICE, inc('alice', 'closed'))).toEqual({ allowed: false, reason: DENY_REASONS.caseClosed, status: 409 });
    expect(canReleaseIncident(MIRA, inc('bob', 'closed')).allowed).toBe(true);
  });

  it('a stale expected_assignee is a 409 after the 403 checks', () => {
    expect(canPatchIncident(MIRA, inc('alice'), { assigned_to: 'bob', expected_assignee: null }))
      .toEqual({ allowed: false, reason: DENY_REASONS.caseAssigneeChanged, status: 409 });
    // An analyst on a case taken meanwhile: 403 first, as on the server.
    expect(canPatchIncident(ALICE, inc('bob'), { assigned_to: 'alice', expected_assignee: null }))
      .toEqual({ allowed: false, reason: DENY_REASONS.assign });
    expect(canPatchIncident(ALICE, inc(null), { assigned_to: 'alice', expected_assignee: null }).allowed).toBe(true);
  });

  it('expected_status answers before expected_assignee', () => {
    const d = canPatchIncident(MIRA, inc('bob'), { assigned_to: 'alice', expected_status: 'closed', expected_assignee: 'alice' });
    expect(d).toEqual({ allowed: false, reason: DENY_REASONS.caseStatusChanged, status: 409 });
  });

  it('an analyst cannot release and close in one request; a manager can', () => {
    expect(canPatchIncident(ALICE, inc('alice'), { status: 'closed', assigned_to: null }))
      .toEqual({ allowed: false, reason: DENY_REASONS.caseClosed, status: 409 });
    expect(canPatchIncident(MIRA, inc('alice'), { status: 'closed', assigned_to: null }).allowed).toBe(true);
  });

  it.each([42, true, ['alice'], 'x'.repeat(65)])('expected_assignee %s is a 422', value => {
    expect(checkIncidentPatchBody({ assigned_to: 'alice', expected_assignee: value }))
      .toMatchObject({ allowed: false, status: 422 });
  });

  it('expected_assignee null or a name is a valid shape', () => {
    expect(checkIncidentPatchBody({ assigned_to: 'alice', expected_assignee: null }).allowed).toBe(true);
    expect(checkIncidentPatchBody({ assigned_to: null, expected_assignee: 'alice' }).allowed).toBe(true);
  });
});
