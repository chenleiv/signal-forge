import { TestBed } from '@angular/core/testing';
import { HttpRequest, provideHttpClient } from '@angular/common/http';
import { signal } from '@angular/core';
import { DemoSimulatorService } from './demo-simulator.service';
import { AuthService } from './auth';
import { CurrentUser, DENY_REASONS, IP_EQUALS_MESSAGE } from '../auth/permissions';

/** Rule writes in demo mode mirror the server: require_admin first (403),
 *  then `ip =` must be one address (422). */

const ANALYST: CurrentUser = { username: 'analyst', display_name: 'Tier 1 Analyst', role: 'analyst' };
const ADMIN: CurrentUser = { username: 'admin', display_name: 'Admin', role: 'admin' };
const RANGE = { name: 'Malware Indicator', conditions: [{ field: 'ip', operator: '=', value: '192.168.0.0/16' }] };
const ONE = { name: 'One host', conditions: [{ field: 'ip', operator: '=', value: '203.0.113.7' }] };

describe('DemoSimulatorService: ip = in rule writes', () => {
  const user = signal<CurrentUser>(ADMIN);
  let sim: DemoSimulatorService;

  beforeEach(() => {
    user.set(ADMIN);
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), { provide: AuthService, useValue: { currentUser: user } }],
    });
    sim = TestBed.inject(DemoSimulatorService);
  });

  const authorize = (method: 'POST' | 'PATCH', url: string, body: object) => {
    const r = new HttpRequest(method, url, body);
    return sim.authorize(r, r.url);
  };

  it('refuses a range on create and on edit with a 422', () => {
    const refused = { allowed: false, reason: IP_EQUALS_MESSAGE, status: 422 };
    expect(authorize('POST', '/api/rules', RANGE)).toEqual(refused);
    expect(authorize('PATCH', '/api/rules/r1', RANGE)).toEqual(refused);
  });

  it('allows one address and a patch without conditions', () => {
    expect(authorize('POST', '/api/rules', ONE).allowed).toBe(true);
    expect(authorize('PATCH', '/api/rules/r1', { enabled: false }).allowed).toBe(true);
  });

  it('an analyst gets the 403 first, as on the server', () => {
    user.set(ANALYST);
    expect(authorize('POST', '/api/rules', RANGE)).toEqual({ allowed: false, reason: DENY_REASONS.admin });
  });
});
