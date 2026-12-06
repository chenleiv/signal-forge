import { TestBed, ComponentFixture } from '@angular/core/testing';
import { HttpRequest, provideHttpClient } from '@angular/common/http';
import { computed, signal } from '@angular/core';
import { Router, provideRouter } from '@angular/router';
import { EMPTY, Observable, of } from 'rxjs';

import { Alerts } from './alerts';
import { AlertDetailDrawerComponent } from './alert-detail-drawer/alert-detail-drawer.component';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { DemoSimulatorService } from '../../core/services/demo-simulator.service';
import { AuthService } from '../../core/services/auth';
import { CurrentUser, DENY_REASONS } from '../../core/auth/permissions';
import { AlertStatus, ThreatAlert } from '../../shared/models/threat.models';

/** Create Case from an alert follows the Take and Close rule (backend:
 *  authz.check_alert_work): anyone on an untaken alert; the owner, a manager
 *  or an admin on a taken one; nobody on a closed one. The drawer hides the
 *  button where the server would refuse, and demo mode refuses the same way. */

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };
const MIRA: CurrentUser = { username: 'mira', display_name: 'Mira Cohen', role: 'manager' };
const ADMIN: CurrentUser = { username: 'admin', display_name: 'Sarah Kim', role: 'admin' };

function makeAlert(id: string, status: AlertStatus, minute: number, owner: string | null = null): ThreatAlert {
  const mm = String(minute).padStart(2, '0');
  return {
    id, source: 'behavioral', detection_source: 'behavioral_detection',
    type: 'RepeatedIP', severity: 'high', ip: '203.0.113.34',
    country: 'Germany', country_code: 'DE', affected_asset: 'Web Server',
    mitre_technique: 'T1071', confidence_score: 80, risk_score: 60,
    message: `alert ${id}`, status, created_at: `2026-11-28T10:${mm}:00Z`,
    acknowledged_at: status === 'acknowledged' ? `2026-11-28T10:${mm}:30Z` : null, owner, event_timeline: [],
  };
}

const ACTIVE = () => [
  makeAlert('ALT-NEW', 'new', 4),
  makeAlert('ALT-MINE', 'acknowledged', 3, 'alice'),
  makeAlert('ALT-BOB', 'acknowledged', 2, 'bob'),
];
const CLOSED = () => [makeAlert('ALT-CLOSED', 'dismissed', 1, 'alice')];

describe('Alerts: who sees Create Case in the drawer', () => {
  const user = signal<CurrentUser | null>(ALICE);
  let fixture: ComponentFixture<Alerts>;
  let el: HTMLElement;

  const setup = (who: CurrentUser) => {
    user.set(who);
    const alerts = signal<ThreatAlert[]>([]);
    TestBed.configureTestingModule({
      imports: [Alerts],
      providers: [
        provideRouter([]),
        { provide: AuthService, useValue: { currentUser: user } },
        { provide: ThreatStoreService, useValue: {
          alerts,
          newAlertCount: computed(() => alerts().filter(a => a.status === 'new').length),
          fetchAlerts: (opts?: { includeDismissed?: boolean }): Observable<ThreatAlert[]> =>
            of(opts?.includeDismissed ? [...ACTIVE(), ...CLOSED()] : ACTIVE()),
          fetchAlertSummary: () => of({
            active_threats: 3, critical_alerts: 0, mttr_min: null, top_attack_type: 'RepeatedIP', blocked_indicators: 0,
          }),
          createCaseFromAlert: () => EMPTY,
        } },
      ],
    });
    fixture = TestBed.createComponent(Alerts);
    document.body.appendChild(fixture.nativeElement);
    fixture.detectChanges();
    fixture.detectChanges();
    el = fixture.nativeElement as HTMLElement;
  };

  afterEach(() => fixture.nativeElement.remove());

  const openTab = (label: string) => {
    [...el.querySelectorAll<HTMLButtonElement>('[role="tab"]')].find(t => t.textContent!.trim().startsWith(label))!.click();
    fixture.detectChanges();
    const all = [...el.querySelectorAll<HTMLButtonElement>('.view-toggle .view-btn')]
      .find(b => b.textContent!.trim().startsWith('All'));
    all?.click();
    fixture.detectChanges();
  };
  const openDrawer = (id: string) => {
    const card = [...el.querySelectorAll<HTMLElement>('.alert-card')].find(c => c.textContent!.includes(`alert ${id}`))!;
    card.querySelector<HTMLButtonElement>('.row-toggle')!.click();
    fixture.detectChanges();
    card.querySelector<HTMLButtonElement>('button[aria-label^="Full details"]')!.click();
    fixture.detectChanges();
  };
  const hasCreateCase = () =>
    [...el.querySelectorAll<HTMLButtonElement>('app-alert-detail-drawer .action-bar button')]
      .some(b => b.textContent!.includes('Create Case'));

  it('an analyst sees it on a new alert and on their own', () => {
    setup(ALICE);
    openDrawer('ALT-NEW');
    expect(hasCreateCase()).toBe(true);
    openTab('Investigation');
    openDrawer('ALT-MINE');
    expect(hasCreateCase()).toBe(true);
  });

  it('an analyst does not see it on someone else\'s alert', () => {
    setup(ALICE);
    openTab('Investigation');
    openDrawer('ALT-BOB');
    expect(hasCreateCase()).toBe(false);
    // The IP pivots stay.
    expect(el.querySelector('app-alert-detail-drawer .action-btn.investigate')).not.toBeNull();
  });

  it.each([MIRA, ADMIN])('a lead sees it on someone else\'s alert (%o)', lead => {
    setup(lead);
    openTab('Investigation');
    openDrawer('ALT-BOB');
    expect(hasCreateCase()).toBe(true);
  });

  it.each([ALICE, MIRA, ADMIN])('nobody sees it on a closed alert (%o)', who => {
    setup(who);
    openTab('Closed');
    openDrawer('ALT-CLOSED');
    expect(el.querySelector('app-alert-detail-drawer')).not.toBeNull();
    expect(hasCreateCase()).toBe(false);
  });
});

describe('AlertDetailDrawerComponent: canCreateCase', () => {
  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [AlertDetailDrawerComponent],
      providers: [
        { provide: Router, useValue: { navigate: () => Promise.resolve(true) } },
        { provide: ThreatStoreService, useValue: { createCaseFromAlert: () => of({ id: 'INC-1001' }) } },
      ],
    });
  });

  const render = (canCreateCase: boolean) => {
    const fixture = TestBed.createComponent(AlertDetailDrawerComponent);
    fixture.componentRef.setInput('alert', makeAlert('ALT-1', 'new', 1));
    fixture.componentRef.setInput('canCreateCase', canCreateCase);
    fixture.detectChanges();
    return { fixture, el: fixture.nativeElement as HTMLElement };
  };
  const caseBtn = (el: HTMLElement) => el.querySelector<HTMLButtonElement>('.action-btn.case');

  it('hides the button when not allowed', () => {
    expect(caseBtn(render(false).el)).toBeNull();
  });

  it('keeps View Case for a case opened here after the rule stops allowing it', () => {
    const { fixture, el } = render(true);
    caseBtn(el)!.click();
    fixture.detectChanges();
    fixture.componentRef.setInput('canCreateCase', false);
    fixture.detectChanges();
    expect(caseBtn(el)!.textContent).toContain('View Case');
  });
});

describe('DemoSimulatorService: case from an alert', () => {
  const user = signal<CurrentUser | null>(ALICE);
  let sim: DemoSimulatorService;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), { provide: AuthService, useValue: { currentUser: user } }],
    });
    sim = TestBed.inject(DemoSimulatorService);
    sim.overlay('/api/alerts', [...ACTIVE(), ...CLOSED()], true);
  });

  const authorize = (who: CurrentUser, id: string) => {
    user.set(who);
    const r = new HttpRequest('POST', `/api/alerts/${id}/case`, {});
    return sim.authorize(r, r.url);
  };

  it('allows anyone on a new alert and the owner on their own', () => {
    for (const who of [ALICE, MIRA, ADMIN]) expect(authorize(who, 'ALT-NEW').allowed).toBe(true);
    expect(authorize(ALICE, 'ALT-MINE').allowed).toBe(true);
  });

  it('refuses an analyst on someone else\'s alert with 403, allows a lead', () => {
    expect(authorize(ALICE, 'ALT-BOB')).toEqual({ allowed: false, reason: DENY_REASONS.alertOwner });
    expect(authorize(MIRA, 'ALT-BOB').allowed).toBe(true);
    expect(authorize(ADMIN, 'ALT-BOB').allowed).toBe(true);
  });

  it('refuses everyone on a closed alert with 409', () => {
    for (const who of [ALICE, MIRA, ADMIN]) {
      expect(authorize(who, 'ALT-CLOSED')).toEqual({ allowed: false, reason: DENY_REASONS.alertClosed, status: 409 });
    }
  });
});
