import { TestBed, ComponentFixture } from '@angular/core/testing';
import { computed, signal } from '@angular/core';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { Observable, of, throwError } from 'rxjs';

import { Alerts } from './alerts';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { AuthService } from '../../core/services/auth';
import { CurrentUser } from '../../core/auth/permissions';
import { AlertStatus, ThreatAlert } from '../../shared/models/threat.models';

/** A take or close that fails: each status gets a clear outcome, and a
 *  failed close the user can retry keeps the dialog and the typed summary.
 *  The Closed count follows alerts closed elsewhere. */

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };

function makeAlert(id: string, status: AlertStatus, minute: number, extra: Partial<ThreatAlert> = {}): ThreatAlert {
  const mm = String(minute).padStart(2, '0');
  return {
    id, source: 'behavioral', detection_source: 'behavioral_detection',
    type: 'RepeatedIP', severity: 'high', ip: '203.0.113.34',
    country: 'Germany', country_code: 'DE', affected_asset: 'Web Server',
    mitre_technique: 'T1071', confidence_score: 80, risk_score: 60,
    message: `alert ${id}`, status, created_at: `2026-11-28T10:${mm}:00Z`,
    acknowledged_at: null, owner: null, event_timeline: [],
    ...extra,
  };
}

const httpError = (status: number, detail?: unknown) =>
  new HttpErrorResponse({ status, error: detail === undefined ? null : { detail } });

describe('Alerts: failed take and close', () => {
  let alerts: ReturnType<typeof signal<ThreatAlert[]>>;
  let fetchAlerts: ReturnType<typeof vi.fn<(opts?: { includeDismissed?: boolean }) => Observable<ThreatAlert[]>>>;
  let takeAlert: ReturnType<typeof vi.fn<(id: string) => Observable<ThreatAlert>>>;
  let closeAlert: ReturnType<typeof vi.fn<() => Observable<ThreatAlert>>>;
  let fixture: ComponentFixture<Alerts>;
  let el: HTMLElement;

  const active = () => [makeAlert('ALT-3', 'new', 3), makeAlert('ALT-2', 'new', 2), makeAlert('ALT-1', 'new', 1)];

  beforeEach(() => {
    alerts = signal<ThreatAlert[]>([]);
    fetchAlerts = vi.fn((opts?: { includeDismissed?: boolean }) => of(opts?.includeDismissed ? [] : active()));
    takeAlert = vi.fn((id: string) => of(makeAlert(id, 'acknowledged', 1, { owner: 'alice' })));
    closeAlert = vi.fn(() => of(makeAlert('ALT-3', 'dismissed', 3)));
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
        } },
      ],
    });
    fixture = TestBed.createComponent(Alerts);
    document.body.appendChild(fixture.nativeElement);
    fixture.detectChanges();
    fixture.detectChanges();   // the effect has seen the first list
    el = fixture.nativeElement as HTMLElement;
    fetchAlerts.mockClear();
  });

  afterEach(() => fixture.nativeElement.remove());

  const card = (id: string) =>
    [...el.querySelectorAll<HTMLElement>('.alert-card')].find(c => c.textContent!.includes(`alert ${id}`))!;
  const dialog = () => el.querySelector<HTMLElement>('[role="dialog"]');
  const actionError = () => el.querySelector('.action-error')?.textContent?.trim() ?? null;
  const reloads = () => fetchAlerts.mock.calls.filter(([opts]) => !opts?.includeDismissed).length;
  const closedReloads = () => fetchAlerts.mock.calls.filter(([opts]) => opts?.includeDismissed).length;

  const take = (id = 'ALT-3') => {
    card(id).querySelector<HTMLButtonElement>('.act-take')!.click();
    fixture.detectChanges();
  };
  const submitClose = (summary: string, id = 'ALT-3') => {
    card(id).querySelector<HTMLButtonElement>('button[aria-haspopup="dialog"]')!.click();
    fixture.detectChanges();
    dialog()!.querySelector<HTMLInputElement>('input[type="radio"]')!.click();
    const ta = dialog()!.querySelector('textarea')!;
    ta.value = summary;
    ta.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    dialog()!.querySelector<HTMLButtonElement>('.dlg-confirm')!.click();
    fixture.detectChanges();
  };

  describe('Take', () => {
    it('on a 403 shows the server reason and reloads the list', () => {
      takeAlert.mockReturnValueOnce(throwError(() => httpError(403, 'Only a manager or an admin can take over')));
      take();
      expect(actionError()).toBe('Only a manager or an admin can take over');
      expect(reloads()).toBe(1);
      expect(closedReloads()).toBe(0);
    });

    it('on a 404 reloads the list and says the alert is gone', () => {
      takeAlert.mockReturnValueOnce(throwError(() => httpError(404, 'Alert not found')));
      take();
      expect(actionError()).toBe('This alert is no longer available; the list was reloaded');
      expect(reloads()).toBe(1);
    });

    it('on a 409 shows the reason and reloads the list and the Closed tab', () => {
      takeAlert.mockReturnValueOnce(throwError(() => httpError(409, 'This alert is closed')));
      take();
      expect(actionError()).toBe('This alert is closed');
      expect(reloads()).toBe(1);
      expect(closedReloads()).toBe(1);
    });

    it('on a 422 shows nothing new, as before', () => {
      takeAlert.mockReturnValueOnce(throwError(() => httpError(422, [{ msg: 'bad' }])));
      take();
      expect(actionError()).toBeNull();
      expect(reloads()).toBe(0);
    });

    it.each([
      [429, 'Too many requests. Wait a moment, then try again.'],
      [500, 'Could not take the alert. Try again.'],
      [503, 'Could not take the alert. Try again.'],
      [0,   'Could not take the alert. Try again.'],
    ])('on a %i shows a message to try again, without a reload', (status, message) => {
      takeAlert.mockReturnValueOnce(throwError(() => httpError(status)));
      take();
      expect(actionError()).toBe(message);
      expect(reloads()).toBe(0);
    });

    it('on an error that is not an HTTP response shows a message to try again', () => {
      takeAlert.mockReturnValueOnce(throwError(() => new Error('boom')));
      take();
      expect(actionError()).toBe('Could not take the alert. Try again.');
    });
  });

  describe('Close', () => {
    it('on a 404 closes the dialog, reloads the list and says the alert is gone', () => {
      closeAlert.mockReturnValueOnce(throwError(() => httpError(404, 'Alert not found')));
      submitClose('Known scanner');
      expect(dialog()).toBeNull();
      expect(actionError()).toBe('This alert is no longer available; the list was reloaded');
      expect(reloads()).toBe(1);
    });

    it('on a 409 closes the dialog and reloads the list and the Closed tab', () => {
      closeAlert.mockReturnValueOnce(throwError(() => httpError(409, 'This alert is closed')));
      submitClose('Known scanner');
      expect(dialog()).toBeNull();
      expect(actionError()).toBe('This alert is closed');
      expect(reloads()).toBe(1);
      expect(closedReloads()).toBe(1);
    });

    it('on a 403 closes the dialog with the server reason', () => {
      closeAlert.mockReturnValueOnce(throwError(() => httpError(403, 'Only a manager or an admin can close it')));
      submitClose('Known scanner');
      expect(dialog()).toBeNull();
      expect(actionError()).toBe('Only a manager or an admin can close it');
    });

    it('on a 422 keeps the dialog open with the reason', () => {
      closeAlert.mockReturnValueOnce(throwError(() => httpError(422, [{ msg: 'Value error, summary cannot contain control characters' }])));
      submitClose('Known scanner');
      expect(dialog()).not.toBeNull();
      expect(dialog()!.querySelector('.server-error')!.textContent).toContain('summary cannot contain control characters');
    });

    it.each([
      [429, 'Too many requests. Wait a moment, then try again.'],
      [500, 'Could not close the alert. Try again.'],
      [502, 'Could not close the alert. Try again.'],
      [0,   'Could not close the alert. Try again.'],
    ])('on a %i keeps the dialog open with the typed summary and the error inside it', (status, message) => {
      closeAlert.mockReturnValueOnce(throwError(() => httpError(status)));
      submitClose('Known scanner from the audit');
      expect(dialog()).not.toBeNull();
      expect(dialog()!.querySelector('textarea')!.value).toBe('Known scanner from the audit');
      expect(dialog()!.querySelector('.server-error')!.textContent!.trim()).toBe(message);
      expect(dialog()!.querySelector('.dlg-confirm')!.getAttribute('aria-disabled')).toBe('false');
      expect(actionError()).toBeNull();
      expect(reloads()).toBe(0);
      expect(card('ALT-3')).toBeDefined();
    });

    it('sends again from the same dialog after a failed request', () => {
      closeAlert.mockReturnValueOnce(throwError(() => httpError(503)));
      submitClose('Known scanner');
      dialog()!.querySelector<HTMLButtonElement>('.dlg-confirm')!.click();
      fixture.detectChanges();
      expect(closeAlert).toHaveBeenCalledTimes(2);
      expect(dialog()).toBeNull();
    });
  });

  describe('Closed count', () => {
    const poll = (list: ThreatAlert[]) => {
      alerts.set(list);
      fixture.detectChanges();
    };

    it('reloads Closed when an alert leaves the list while an older one of its status stays', () => {
      const [a3, , a1] = active();
      poll([a3, a1]);                  // ALT-2 left, ALT-1 (older) stayed: closed elsewhere
      expect(closedReloads()).toBe(1);
    });

    it('does not reload Closed when the oldest alert leaves (eviction)', () => {
      const [a3, a2] = active();
      poll([makeAlert('ALT-4', 'new', 4), a3, a2]);
      expect(closedReloads()).toBe(0);
    });

    it('does not reload Closed on a poll with no change', () => {
      poll(active());
      expect(closedReloads()).toBe(0);
    });

    it('does not reload Closed for an alert closed here', async () => {
      submitClose('done');
      await fixture.whenStable();
      fixture.detectChanges();
      expect(closedReloads()).toBe(0);
    });
  });
});
