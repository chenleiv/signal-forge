import { TestBed, ComponentFixture } from '@angular/core/testing';
import { computed, signal } from '@angular/core';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { Observable, of, throwError } from 'rxjs';

import { Alerts } from './alerts';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { AuthService } from '../../core/services/auth';
import { CurrentUser, DENY_REASONS } from '../../core/auth/permissions';
import { AlertStatus, AlertVerdict, Incident, ThreatAlert } from '../../shared/models/threat.models';

/** Alert rows open in place: the toggle, several open rows, polls, Escape,
 *  focus, and Take, Close and Create Case failing while a row is open. */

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

describe('Alerts: rows opened in place', () => {
  let active: ThreatAlert[];
  let closed: ThreatAlert[];
  let alerts: ReturnType<typeof signal<ThreatAlert[]>>;
  let fetchAlerts: ReturnType<typeof vi.fn<(opts?: { includeDismissed?: boolean }) => Observable<ThreatAlert[]>>>;
  let takeAlert: ReturnType<typeof vi.fn<(id: string, owner: string | null) => Observable<ThreatAlert>>>;
  let closeAlert: ReturnType<typeof vi.fn<(id: string, verdict: AlertVerdict, summary: string | null, owner: string | null) => Observable<ThreatAlert>>>;
  let createCaseFromAlert: ReturnType<typeof vi.fn<(id: string) => Observable<Incident>>>;
  let fixture: ComponentFixture<Alerts>;
  let el: HTMLElement;

  beforeEach(() => {
    active = [makeAlert('ALT-1', 'new'), makeAlert('ALT-2', 'new'), makeAlert('ALT-3', 'acknowledged', { owner: 'bob' })];
    closed = [];
    alerts = signal<ThreatAlert[]>([]);
    fetchAlerts = vi.fn((opts?: { includeDismissed?: boolean }) =>
      of(opts?.includeDismissed ? [...active, ...closed] : active));
    takeAlert = vi.fn<(id: string, owner: string | null) => Observable<ThreatAlert>>();
    closeAlert = vi.fn<(id: string, verdict: AlertVerdict, summary: string | null, owner: string | null) => Observable<ThreatAlert>>();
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
            active_threats: 3, critical_alerts: 0, mttr_min: null, top_attack_type: 'RepeatedIP', blocked_indicators: 0,
          }),
          takeAlert,
          closeAlert,
          createCaseFromAlert,
        } },
      ],
    });
    fixture = TestBed.createComponent(Alerts);
    document.body.appendChild(fixture.nativeElement);
    fixture.detectChanges();
    el = fixture.nativeElement as HTMLElement;
    fetchAlerts.mockClear();
  });

  afterEach(() => fixture.nativeElement.remove());

  const row = (id: string) => el.querySelector<HTMLElement>(`.alert-card[data-alert-id="${id}"]`);
  const toggle = (id: string) => row(id)!.querySelector<HTMLButtonElement>('.row-toggle')!;
  const region = (id: string) => el.querySelector<HTMLElement>(`[id="alert-details-${id}"]`)!;
  const details = (id: string) => region(id).querySelector('app-alert-row-details');
  const rowButton = (id: string, name: RegExp) =>
    [...row(id)!.querySelectorAll<HTMLButtonElement>('button')]
      .find(b => name.test(b.getAttribute('aria-label') ?? b.textContent!.trim()));
  const caseButton = (id: string) => region(id).querySelector<HTMLButtonElement>('.row-case');
  const listError = () => el.querySelector('.action-error');
  const reloads = () => fetchAlerts.mock.calls.filter(([opts]) => !opts?.includeDismissed).length;
  const closedReloads = () => fetchAlerts.mock.calls.filter(([opts]) => opts?.includeDismissed).length;
  const click = (target: HTMLElement) => {
    target.click();
    fixture.detectChanges();
  };
  const open = (id: string) => click(toggle(id));

  it('the toggle is a button with aria-expanded and aria-controls naming the details region', () => {
    const t = toggle('ALT-1');
    expect(t.tagName).toBe('BUTTON');
    expect(t.type).toBe('button');
    expect(t.getAttribute('aria-label')).toBe('Details: RepeatedIP from 203.0.113.34');
    expect(t.getAttribute('aria-expanded')).toBe('false');
    expect(t.getAttribute('aria-controls')).toBe('alert-details-ALT-1');
    expect(region('ALT-1').getAttribute('role')).toBe('region');
    expect(region('ALT-1').getAttribute('aria-labelledby')).toBe(t.id);
    expect(region('ALT-1').hidden).toBe(true);
    expect(details('ALT-1')).toBeNull();

    open('ALT-1');
    expect(t.getAttribute('aria-expanded')).toBe('true');
    expect(region('ALT-1').hidden).toBe(false);
    expect(details('ALT-1')!.textContent).toContain('Alert ID');
    expect(details('ALT-1')!.textContent).toContain('ALT-1');
    // In place: the drawer does not open.
    expect(el.querySelector('app-alert-detail-drawer')).toBeNull();

    open('ALT-1');
    expect(t.getAttribute('aria-expanded')).toBe('false');
    expect(region('ALT-1').hidden).toBe(true);
    expect(details('ALT-1')).toBeNull();
  });

  it('several rows can be open at once', () => {
    open('ALT-1');
    open('ALT-2');
    expect(toggle('ALT-1').getAttribute('aria-expanded')).toBe('true');
    expect(toggle('ALT-2').getAttribute('aria-expanded')).toBe('true');
  });

  it('a click on the row opens and closes it; Take and Close on the row do not', () => {
    click(row('ALT-1')!);
    expect(toggle('ALT-1').getAttribute('aria-expanded')).toBe('true');
    // A click inside the open details does not close it.
    click(details('ALT-1') as HTMLElement);
    expect(toggle('ALT-1').getAttribute('aria-expanded')).toBe('true');
    click(row('ALT-1')!);
    expect(toggle('ALT-1').getAttribute('aria-expanded')).toBe('false');

    takeAlert.mockReturnValueOnce(throwError(() => httpError(500)));
    click(rowButton('ALT-2', /^Take alert/)!);
    expect(toggle('ALT-2').getAttribute('aria-expanded')).toBe('false');
    click(rowButton('ALT-2', /^Close alert/)!);
    expect(el.querySelector('app-close-alert-dialog')).not.toBeNull();
    expect(toggle('ALT-2').getAttribute('aria-expanded')).toBe('false');
  });

  it('an open row stays open when a poll brings fresh copies and a new alert on top', () => {
    open('ALT-1');
    const t = toggle('ALT-1');
    alerts.set([
      makeAlert('ALT-9', 'new', { created_at: '2026-11-28T10:09:00Z' }),
      makeAlert('ALT-1', 'new', { risk_score: 77 }),
      makeAlert('ALT-2', 'new'),
    ]);
    fixture.detectChanges();
    // The same row and button, still open, showing the fresh copy.
    expect(toggle('ALT-1')).toBe(t);
    expect(t.getAttribute('aria-expanded')).toBe('true');
    expect(details('ALT-1')!.textContent).toContain('77 / 100');
    expect(toggle('ALT-9').getAttribute('aria-expanded')).toBe('false');
  });

  it('an open row whose alert is gone closes, and focus moves to the list', async () => {
    open('ALT-1');
    toggle('ALT-1').focus();
    alerts.set([makeAlert('ALT-2', 'new')]);
    fixture.detectChanges();
    await fixture.whenStable();
    expect(row('ALT-1')).toBeNull();
    expect(fixture.componentInstance.expanded().has('ALT-1')).toBe(false);
    expect(document.activeElement).toBe(el.querySelector('#alerts-tabpanel'));
  });

  it('Escape inside an open row closes it and puts focus on its toggle', async () => {
    open('ALT-1');
    const inside = rowButton('ALT-1', /^Full details/)!;
    inside.focus();
    const esc = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true });
    inside.dispatchEvent(esc);
    fixture.detectChanges();
    await fixture.whenStable();
    expect(esc.defaultPrevented).toBe(true);
    expect(toggle('ALT-1').getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(toggle('ALT-1'));
  });

  it('Escape on a closed row does nothing', () => {
    const esc = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true });
    toggle('ALT-1').dispatchEvent(esc);
    fixture.detectChanges();
    expect(esc.defaultPrevented).toBe(false);
    expect(toggle('ALT-1').getAttribute('aria-expanded')).toBe('false');
  });

  it.each([
    ['on the open row', 'ALT-1'],
    ['on another row while one is open', 'ALT-2'],
  ])('Take refused at the cap of 100 taken alerts (409) %s shows the server message and keeps the row open', (_, takeOn) => {
    open('ALT-1');
    takeAlert.mockReturnValueOnce(throwError(() => httpError(409, DENY_REASONS.investigationFull)));
    click(rowButton(takeOn, /^Take alert/)!);

    expect(listError()!.textContent!.trim()).toBe('100 alerts are under investigation; close some before taking more');
    expect(listError()!.getAttribute('role')).toBe('alert');
    // Both lists reload (a 409), and the alert is still new: the row stays.
    expect(reloads()).toBe(1);
    expect(closedReloads()).toBe(1);
    expect(toggle('ALT-1').getAttribute('aria-expanded')).toBe('true');
    expect(details('ALT-1')).not.toBeNull();
    // The Take did not open the collapsed row.
    expect(toggle('ALT-2').getAttribute('aria-expanded')).toBe('false');
  });

  it('a Take that fails to retry (500) while the row is open keeps it open', () => {
    open('ALT-1');
    takeAlert.mockReturnValueOnce(throwError(() => httpError(500)));
    click(rowButton('ALT-1', /^Take alert/)!);
    expect(listError()!.textContent!.trim()).toBe('Could not take the alert. Try again.');
    expect(reloads()).toBe(0);
    expect(toggle('ALT-1').getAttribute('aria-expanded')).toBe('true');
  });

  it('a Close refused (409) while the row is open shows the reason and keeps the row open', () => {
    open('ALT-1');
    click(rowButton('ALT-1', /^Close alert/)!);
    closeAlert.mockReturnValueOnce(throwError(() => httpError(409, "This alert's owner changed since you loaded it")));
    fixture.componentInstance.confirmClose({ verdict: 'benign', summary: null });
    fixture.detectChanges();
    expect(el.querySelector('app-close-alert-dialog')).toBeNull();
    expect(listError()!.textContent!.trim()).toBe("This alert's owner changed since you loaded it");
    expect(toggle('ALT-1').getAttribute('aria-expanded')).toBe('true');
  });

  describe('Create Case in an open row', () => {
    it('is not on the collapsed row, only in the open details', () => {
      expect(rowButton('ALT-1', /Create Case/)).toBeUndefined();
      open('ALT-1');
      expect(caseButton('ALT-1')!.textContent!.trim()).toBe('Create Case');
      expect(caseButton('ALT-1')!.getAttribute('aria-label')).toBe('Create Case for RepeatedIP from 203.0.113.34');
    });

    it('on success stays on the list and links to the case', () => {
      open('ALT-1');
      createCaseFromAlert.mockReturnValueOnce(of({ id: 'INC-1001' } as Incident));
      click(caseButton('ALT-1')!);
      expect(createCaseFromAlert).toHaveBeenCalledWith('ALT-1');
      expect(caseButton('ALT-1')).toBeNull();
      const link = region('ALT-1').querySelector<HTMLAnchorElement>('a.row-link')!;
      expect(link.textContent!.trim()).toBe('View case INC-1001');
      expect(link.getAttribute('href')).toContain('/incidents?id=INC-1001');
      expect(toggle('ALT-1').getAttribute('aria-expanded')).toBe('true');
    });

    it('on a 409 shows the reason in the row, hides the button and reloads both lists', () => {
      open('ALT-1');
      createCaseFromAlert.mockReturnValueOnce(throwError(() => httpError(409, 'This alert is closed')));
      click(caseButton('ALT-1')!);
      const error = region('ALT-1').querySelector('.row-case-error')!;
      expect(error.textContent!.trim()).toBe('This alert is closed');
      expect(error.getAttribute('role')).toBe('alert');
      expect(caseButton('ALT-1')).toBeNull();
      expect(reloads()).toBe(1);
      expect(closedReloads()).toBe(1);
      expect(listError()).toBeNull();
    });

    it('on a 404 says the alert is gone', () => {
      open('ALT-1');
      createCaseFromAlert.mockReturnValueOnce(throwError(() => httpError(404, 'Alert not found')));
      click(caseButton('ALT-1')!);
      expect(region('ALT-1').querySelector('.row-case-error')!.textContent!.trim())
        .toBe('This alert is no longer available; the list was reloaded');
      expect(caseButton('ALT-1')).toBeNull();
    });

    it.each([
      [429, 'Too many requests. Wait a moment, then try again.'],
      [500, 'Could not create the case. Try again.'],
      [0,   'Could not create the case. Try again.'],
    ])('on a %i shows a message to try again and keeps the button', (status, message) => {
      open('ALT-1');
      createCaseFromAlert.mockReturnValueOnce(throwError(() => httpError(status)));
      click(caseButton('ALT-1')!);
      expect(region('ALT-1').querySelector('.row-case-error')!.textContent!.trim()).toBe(message);
      expect(caseButton('ALT-1')!.disabled).toBe(false);
      expect(reloads()).toBe(0);
    });

    it("is hidden for an analyst on someone else's alert", () => {
      click([...el.querySelectorAll<HTMLButtonElement>('[role="tab"]')].find(t => t.textContent!.includes('Investigation'))!);
      click([...el.querySelectorAll<HTMLButtonElement>('.view-toggle .view-btn')].find(b => b.textContent!.trim().startsWith('All'))!);
      open('ALT-3');
      expect(details('ALT-3')).not.toBeNull();
      expect(caseButton('ALT-3')).toBeNull();
    });
  });

  it('Full details opens the drawer, and focus returns to the button when it closes', async () => {
    open('ALT-1');
    const full = rowButton('ALT-1', /^Full details/)!;
    expect(full.getAttribute('aria-label')).toBe('Full details for RepeatedIP from 203.0.113.34');
    click(full);
    const drawer = el.querySelector('app-alert-detail-drawer')!;
    expect(drawer).not.toBeNull();
    click(drawer.querySelector<HTMLButtonElement>('.close-btn')!);
    await fixture.whenStable();
    expect(el.querySelector('app-alert-detail-drawer')).toBeNull();
    expect(document.activeElement).toBe(full);
  });
});
