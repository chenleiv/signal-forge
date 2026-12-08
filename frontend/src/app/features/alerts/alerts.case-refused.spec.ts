import { TestBed, ComponentFixture } from '@angular/core/testing';
import { computed, signal } from '@angular/core';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { Observable, of, throwError } from 'rxjs';

import { Alerts } from './alerts';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { AuthService } from '../../core/services/auth';
import { CurrentUser } from '../../core/auth/permissions';
import { AlertStatus, Incident, ThreatAlert } from '../../shared/models/threat.models';

/** Create Case in the alert drawer loses a race (the alert was taken or
 *  closed meanwhile, or is gone): the reason shows in the drawer, the button
 *  hides and the lists reload, as for Take and Close. A failure to retry
 *  (429, 5xx, network) keeps the button. */

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };

function makeAlert(id: string, status: AlertStatus, extra: Partial<ThreatAlert> = {}): ThreatAlert {
  return {
    id, source: 'behavioral', detection_source: 'behavioral_detection',
    type: 'RepeatedIP', severity: 'high', ip: '203.0.113.34',
    country: 'Germany', country_code: 'DE', affected_asset: 'Web Server',
    mitre_technique: 'T1071', confidence_score: 80, risk_score: 60,
    message: `alert ${id}`, status, created_at: '2026-11-28T10:03:00Z',
    acknowledged_at: null, owner: null, event_timeline: [],
    ...extra,
  };
}

const httpError = (status: number, detail?: unknown) =>
  new HttpErrorResponse({ status, error: detail === undefined ? null : { detail } });

describe('Alerts: Create Case refused in the drawer', () => {
  let active: ThreatAlert[];
  let closed: ThreatAlert[];
  let fetchAlerts: ReturnType<typeof vi.fn<(opts?: { includeDismissed?: boolean }) => Observable<ThreatAlert[]>>>;
  let createCaseFromAlert: ReturnType<typeof vi.fn<(id: string) => Observable<Incident>>>;
  let fixture: ComponentFixture<Alerts>;
  let el: HTMLElement;

  beforeEach(() => {
    active = [makeAlert('ALT-1', 'new')];
    closed = [];
    const alerts = signal<ThreatAlert[]>([]);
    fetchAlerts = vi.fn((opts?: { includeDismissed?: boolean }) =>
      of(opts?.includeDismissed ? [...active, ...closed] : active));
    createCaseFromAlert = vi.fn<(id: string) => Observable<Incident>>();
    TestBed.configureTestingModule({
      imports: [Alerts],
      providers: [
        provideRouter([]),
        { provide: AuthService, useValue: { currentUser: signal<CurrentUser | null>(ALICE) } },
        { provide: ThreatStoreService, useValue: {
          alerts,
          newAlertCount: computed(() => alerts().filter(a => a.status === 'new').length),
          fetchAlerts,
          fetchAlertSummary: () => of({
            active_threats: 1, critical_alerts: 0, mttr_min: null, top_attack_type: 'RepeatedIP', blocked_indicators: 0,
          }),
          createCaseFromAlert,
        } },
      ],
    });
    fixture = TestBed.createComponent(Alerts);
    document.body.appendChild(fixture.nativeElement);
    fixture.detectChanges();
    el = fixture.nativeElement as HTMLElement;
    el.querySelector<HTMLElement>('.alert-card .row-toggle')!.click();
    fixture.detectChanges();
    el.querySelector<HTMLElement>('.alert-card button[aria-label^="Full details"]')!.click();
    fixture.detectChanges();
    fetchAlerts.mockClear();
  });

  afterEach(() => fixture.nativeElement.remove());

  const drawer = () => el.querySelector<HTMLElement>('app-alert-detail-drawer')!;
  const caseButton = () => drawer().querySelector<HTMLButtonElement>('.action-btn.case');
  const caseError = () => drawer().querySelector('.case-error');
  const listError = () => el.querySelector('.action-error');
  const reloads = () => fetchAlerts.mock.calls.filter(([opts]) => !opts?.includeDismissed).length;
  const closedReloads = () => fetchAlerts.mock.calls.filter(([opts]) => opts?.includeDismissed).length;

  const createCase = () => {
    caseButton()!.click();
    fixture.detectChanges();
  };

  it('shows Create Case for a new alert before anything fails', () => {
    expect(caseButton()!.textContent).toContain('Create Case');
    expect(caseError()).toBeNull();
  });

  it('on a 409 (closed meanwhile) shows the reason in the drawer, hides the button and reloads both lists', () => {
    // The server's state after someone closed it.
    active = [];
    closed = [makeAlert('ALT-1', 'dismissed', { closed_by: 'bob' })];
    createCaseFromAlert.mockReturnValueOnce(throwError(() => httpError(409, 'This alert is closed')));
    createCase();
    expect(caseError()!.textContent!.trim()).toBe('This alert is closed');
    expect(caseError()!.getAttribute('role')).toBe('alert');
    expect(caseButton()).toBeNull();
    expect(reloads()).toBe(1);
    expect(closedReloads()).toBe(1);
    // In the drawer only: on phones the drawer covers the list banner.
    expect(listError()).toBeNull();
  });

  it('on a 403 (taken by another analyst meanwhile) shows the reason and the reloaded alert keeps the button hidden', () => {
    const owned = makeAlert('ALT-1', 'acknowledged', { owner: 'bob' });
    active = [owned];
    createCaseFromAlert.mockReturnValueOnce(throwError(() =>
      httpError(403, "Only the alert's owner, a manager or an admin can change this alert")));
    createCase();
    expect(caseError()!.textContent!.trim()).toBe("Only the alert's owner, a manager or an admin can change this alert");
    expect(caseButton()).toBeNull();
    expect(reloads()).toBe(1);
    expect(closedReloads()).toBe(0);
    // The drawer now holds the reloaded copy, owned by bob.
    expect(fixture.componentInstance.selectedAlert()?.owner).toBe('bob');
  });

  it('on a 404 says the alert is gone and hides the button', () => {
    active = [];
    createCaseFromAlert.mockReturnValueOnce(throwError(() => httpError(404, 'Alert not found')));
    createCase();
    expect(caseError()!.textContent!.trim()).toBe('This alert is no longer available; the list was reloaded');
    expect(caseButton()).toBeNull();
    expect(reloads()).toBe(1);
  });

  it.each([
    [429, 'Too many requests. Wait a moment, then try again.'],
    [500, 'Could not create the case. Try again.'],
    [503, 'Could not create the case. Try again.'],
    [0,   'Could not create the case. Try again.'],
  ])('on a %i shows a message to try again and keeps the button, without a reload', (status, message) => {
    createCaseFromAlert.mockReturnValueOnce(throwError(() => httpError(status)));
    createCase();
    expect(caseError()!.textContent!.trim()).toBe(message);
    expect(caseButton()!.disabled).toBe(false);
    expect(caseButton()!.textContent).toContain('Create Case');
    expect(reloads()).toBe(0);
  });

  it('clears the message when the drawer closes', () => {
    createCaseFromAlert.mockReturnValueOnce(throwError(() => httpError(409, 'This alert is closed')));
    createCase();
    drawer().querySelector<HTMLButtonElement>('.close-btn')!.click();
    fixture.detectChanges();
    el.querySelector<HTMLElement>('.alert-card')?.click();
    fixture.detectChanges();
    expect(el.querySelector('app-alert-detail-drawer .case-error')).toBeNull();
  });
});
