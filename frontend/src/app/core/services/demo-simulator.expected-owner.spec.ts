import { TestBed } from '@angular/core/testing';
import { HttpRequest, provideHttpClient } from '@angular/common/http';
import { signal } from '@angular/core';
import { DemoSimulatorService } from './demo-simulator.service';
import { AuthService } from './auth';
import { CurrentUser, DENY_REASONS, canPatchAlert, checkAlertPatchBody } from '../auth/permissions';
import { AlertStatus, ThreatAlert } from '../../shared/models/threat.models';

/** The optional expected_owner on an alert PATCH, mirrored in the browser
 *  (backend: authz.check_alert_patch): the permission check first (403),
 *  then 409 when the named owner (null: unowned) is not the alert's owner.
 *  Without the field nothing is checked for the owner. */

const ANALYST: CurrentUser = { username: 'analyst', display_name: 'Tier 1 Analyst', role: 'analyst' };
const MANAGER: CurrentUser = { username: 'manager', display_name: 'SOC Manager', role: 'manager' };
const ADMIN: CurrentUser = { username: 'admin', display_name: 'Admin', role: 'admin' };

function alert(id: string, status: AlertStatus, owner: string | null): ThreatAlert {
  return {
    id, source: 'rule', detection_source: 'sigma_rule', type: 'SQLi', severity: 'high', ip: '203.0.113.5',
    country: 'x', country_code: 'XX', affected_asset: 'x', mitre_technique: 'T1190', confidence_score: 50,
    risk_score: 50, message: id, status, created_at: '2026-11-30T09:00:00Z', acknowledged_at: null, owner,
    event_timeline: [],
  };
}

const CONFLICT = { allowed: false, reason: DENY_REASONS.alertOwnerChanged, status: 409 };
const TAKE = { status: 'acknowledged' };
const CLOSE = { status: 'dismissed', verdict: 'benign', summary: 'noise' };

describe('canPatchAlert', () => {
  it.each([MANAGER, ADMIN])('lets a lead change an alert whose owner matches (%o)', lead => {
    expect(canPatchAlert(lead, alert('A', 'acknowledged', 'someone'), { ...TAKE, expected_owner: 'someone' }).allowed)
      .toBe(true);
    expect(canPatchAlert(lead, alert('A', 'new', null), { ...CLOSE, expected_owner: null }).allowed).toBe(true);
  });

  it.each([MANAGER, ADMIN])('answers 409 to a lead who saw it unowned (%o)', lead => {
    for (const body of [TAKE, CLOSE]) {
      expect(canPatchAlert(lead, alert('A', 'acknowledged', 'someone'), { ...body, expected_owner: null }))
        .toEqual(CONFLICT);
    }
  });

  it('answers 409 when an owner is named on an unowned alert', () => {
    expect(canPatchAlert(ANALYST, alert('A', 'new', null), { ...TAKE, expected_owner: 'someone' })).toEqual(CONFLICT);
  });

  it('treats a taken alert without an owner as unowned', () => {
    expect(canPatchAlert(ANALYST, alert('A', 'acknowledged', null), { ...TAKE, expected_owner: null }).allowed)
      .toBe(true);
  });

  it('keeps 403 for an analyst on someone else\'s alert, whatever was expected', () => {
    for (const expected of [null, 'someone', 'analyst']) {
      expect(canPatchAlert(ANALYST, alert('A', 'acknowledged', 'someone'), { ...TAKE, expected_owner: expected }))
        .toEqual({ allowed: false, reason: DENY_REASONS.alertOwner });
    }
  });

  it('keeps the closed alert 409 message', () => {
    expect(canPatchAlert(MANAGER, alert('A', 'dismissed', 'someone'), { ...TAKE, expected_owner: null }))
      .toEqual({ allowed: false, reason: DENY_REASONS.alertClosed, status: 409 });
  });

  it('checks nothing about the owner without the field', () => {
    expect(canPatchAlert(MANAGER, alert('A', 'acknowledged', 'someone'), TAKE).allowed).toBe(true);
  });
});

describe('checkAlertPatchBody: expected_owner', () => {
  it.each([null, 'alice', 'x'.repeat(64)])('accepts %o', value => {
    expect(checkAlertPatchBody({ ...TAKE, expected_owner: value }).allowed).toBe(true);
  });

  it.each([1, true, ['alice'], { u: 'alice' }, 'x'.repeat(65)])('refuses %o with a 422', value => {
    const d = checkAlertPatchBody({ ...TAKE, expected_owner: value });
    expect(d.allowed).toBe(false);
    expect(d.allowed === false && d.status).toBe(422);
  });
});

describe('DemoSimulatorService: expected_owner', () => {
  let sim: DemoSimulatorService;
  const user = signal<CurrentUser | null>(MANAGER);

  beforeEach(() => {
    user.set(MANAGER);
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), { provide: AuthService, useValue: { currentUser: user } }],
    });
    sim = TestBed.inject(DemoSimulatorService);
    sim.overlay('/api/alerts', [alert('A-NEW', 'new', null), alert('A-TAKEN', 'acknowledged', 'someone')], true);
  });

  const req = (id: string, body: object) => new HttpRequest('PATCH', `/api/alerts/${id}`, body);
  const authorize = (id: string, body: object) => { const r = req(id, body); return sim.authorize(r, r.url); };

  it('answers 409 like the server when the owner changed', () => {
    expect(authorize('A-TAKEN', { ...TAKE, expected_owner: null })).toEqual(CONFLICT);
  });

  it('sees an owner set by a take simulated here', () => {
    user.set(ANALYST);
    const take = req('A-NEW', { ...TAKE, expected_owner: null });
    expect(sim.authorize(take, take.url).allowed).toBe(true);
    sim.simulate(take, take.url);
    user.set(MANAGER);
    expect(authorize('A-NEW', { ...CLOSE, expected_owner: null })).toEqual(CONFLICT);
    expect(authorize('A-NEW', { ...CLOSE, expected_owner: 'analyst' }).allowed).toBe(true);
  });

  it('refuses an invalid expected_owner with a 422 before the owner check', () => {
    const d = authorize('A-TAKEN', { ...TAKE, expected_owner: 7 });
    expect(d.allowed === false && d.status).toBe(422);
  });
});
