import { CurrentUser, DENY_REASONS, canPatchIncident, checkIncidentPatchBody } from './permissions';
import { reopenNote } from '../../shared/models/threat.models';

/** The client mirror of the case close rules (backend: schemas.IncidentPatch,
 *  authz.check_incident_patch, routers/incidents._reopen_note). */

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice', role: 'analyst' };
const MIRA: CurrentUser = { username: 'mira', display_name: 'Mira', role: 'manager' };

describe('checkIncidentPatchBody', () => {
  const ok = (body: Record<string, unknown>) => expect(checkIncidentPatchBody(body)).toEqual({ allowed: true });
  const bad = (body: Record<string, unknown>, reason: string) =>
    expect(checkIncidentPatchBody(body)).toEqual({ allowed: false, reason, status: 422 });

  it('accepts a close with or without a verdict and summary, and other changes', () => {
    ok({ status: 'closed' });
    ok({ status: 'closed', verdict: 'benign', summary: 'fine', expected_status: 'open' });
    ok({ status: 'closed', verdict: null, summary: null });
    ok({ status: 'investigating' });
    ok({ assigned_to: 'alice' });
  });

  it('allows a verdict and summary only with status closed', () => {
    bad({ status: 'open', verdict: 'benign' }, 'verdict and summary are allowed only with status closed');
    bad({ summary: 'x' }, 'verdict and summary are allowed only with status closed');
  });

  it('checks the verdict, the summary and expected_status', () => {
    bad({ status: 'closed', verdict: 'maybe' }, 'verdict must be one of: true_positive, false_positive, benign');
    bad({ status: 'closed', summary: 5 }, 'summary must be a string');
    bad({ status: 'closed', summary: 'x'.repeat(281) }, 'summary is limited to 280 characters');
    bad({ status: 'closed', summary: ' '.repeat(1001) }, 'String should have at most 1000 characters');
    bad({ status: 'closed', summary: 'a b' }, 'summary cannot contain control characters');
    bad({ status: 'closed', expected_status: null }, 'expected_status must be one of: open, investigating, contained, closed');
    ok({ status: 'closed', summary: '\u{1F468}‍\u{1F469}' });
    ok({ status: 'closed', summary: '\u{1F600}'.repeat(280) });
  });
});

describe('canPatchIncident: case close conflicts', () => {
  const inc = (status: 'open' | 'closed', assigned_to: string | null = 'alice') => ({ status, assigned_to });

  it('refuses closing a closed case with 409, after the 403 check', () => {
    expect(canPatchIncident(ALICE, inc('closed'), { status: 'closed' }))
      .toEqual({ allowed: false, reason: DENY_REASONS.caseClosed, status: 409 });
    expect(canPatchIncident(ALICE, inc('closed', 'bob'), { status: 'closed' }))
      .toEqual({ allowed: false, reason: DENY_REASONS.work });
    expect(canPatchIncident(MIRA, inc('closed', 'bob'), { status: 'closed' })).toMatchObject({ status: 409 });
  });

  it('refuses a stale expected_status with 409 and allows a matching one', () => {
    expect(canPatchIncident(ALICE, inc('open'), { status: 'closed', expected_status: 'contained' }))
      .toEqual({ allowed: false, reason: DENY_REASONS.caseStatusChanged, status: 409 });
    expect(canPatchIncident(ALICE, inc('open'), { status: 'closed', expected_status: 'open' })).toEqual({ allowed: true });
    expect(canPatchIncident(ALICE, inc('closed'), { status: 'open', expected_status: 'closed' })).toEqual({ allowed: true });
  });

  it('does not check conflicts when the case status is unknown', () => {
    expect(canPatchIncident(ALICE, { assigned_to: 'alice' }, { status: 'closed', expected_status: 'open' }))
      .toEqual({ allowed: true });
  });
});

describe('reopenNote', () => {
  it('matches the server text', () => {
    expect(reopenNote({ verdict: 'true_positive', summary: 'Real', closed_by: 'alice', closed_at: '2026-12-01T10:00:00Z' }))
      .toBe('Reopened. Previous verdict: True positive. Closed by alice at 2026-12-01T10:00:00Z. Summary: Real');
    expect(reopenNote({ verdict: null, summary: null, closed_by: 'alice', closed_at: null }))
      .toBe('Reopened. Previous verdict: none. Closed by alice.');
  });

  it('is null for a case closed before verdicts were recorded', () => {
    expect(reopenNote({})).toBeNull();
    expect(reopenNote({ verdict: null, summary: null, closed_by: null, closed_at: null })).toBeNull();
  });
});
