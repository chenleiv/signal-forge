import { TestBed, ComponentFixture } from '@angular/core/testing';
import { computed, signal } from '@angular/core';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse, HttpHeaders } from '@angular/common/http';
import { Observable, of, throwError } from 'rxjs';

import { Alerts } from './alerts';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { AuthService } from '../../core/services/auth';
import { CurrentUser } from '../../core/auth/permissions';
import { AlertStatus, ThreatAlert } from '../../shared/models/threat.models';

/** Take and Close fed the exact failed responses recorded from a real
 *  server (DEMO_MODE=false, 2026-12-02; backend/tests/test_alert_write_failures.py
 *  keeps the server side of the same answers):
 *  - 404 {"detail": "Alert not found"} (the alert was evicted)
 *  - 429 {"error": "Rate limit exceeded: 30 per 1 minute"}, Retry-After: 60
 *  - 500 text/plain "Internal Server Error"
 *  The other suites build these errors with a `detail` body only. */

const RECORDED: Record<'404' | '429' | '500', HttpErrorResponse> = {
  '404': new HttpErrorResponse({
    status: 404, statusText: 'Not Found', url: '/api/alerts/ALT-0001',
    headers: new HttpHeaders({ 'content-type': 'application/json' }),
    error: { detail: 'Alert not found' },
  }),
  '429': new HttpErrorResponse({
    status: 429, statusText: 'Too Many Requests', url: '/api/alerts/ALT-0001',
    headers: new HttpHeaders({ 'content-type': 'application/json', 'retry-after': '60' }),
    error: { error: 'Rate limit exceeded: 30 per 1 minute' },
  }),
  '500': new HttpErrorResponse({
    status: 500, statusText: 'Internal Server Error', url: '/api/alerts/ALT-0001',
    headers: new HttpHeaders({ 'content-type': 'text/plain; charset=utf-8' }),
    error: 'Internal Server Error',
  }),
};

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };

function makeAlert(id: string, status: AlertStatus, minute: number): ThreatAlert {
  return {
    id, source: 'rule', detection_source: 'correlation_engine',
    type: 'Local check', severity: 'high', ip: '203.0.113.34',
    country: 'Germany', country_code: 'DE', affected_asset: 'Web Server',
    mitre_technique: 'T1071', confidence_score: 80, risk_score: 60,
    message: `alert ${id}`, status, created_at: `2026-12-02T10:0${minute}:00Z`,
    acknowledged_at: null, owner: null, event_timeline: [],
  };
}

describe('Alerts: Take and Close with the responses of a real server', () => {
  let fetchAlerts: ReturnType<typeof vi.fn<(opts?: { includeDismissed?: boolean }) => Observable<ThreatAlert[]>>>;
  let takeAlert: ReturnType<typeof vi.fn<() => Observable<ThreatAlert>>>;
  let closeAlert: ReturnType<typeof vi.fn<() => Observable<ThreatAlert>>>;
  let fixture: ComponentFixture<Alerts>;
  let el: HTMLElement;

  beforeEach(() => {
    const alerts = signal<ThreatAlert[]>([]);
    fetchAlerts = vi.fn((opts?: { includeDismissed?: boolean }) =>
      of(opts?.includeDismissed ? [] : [makeAlert('ALT-2', 'new', 2), makeAlert('ALT-1', 'new', 1)]));
    takeAlert = vi.fn<() => Observable<ThreatAlert>>();
    closeAlert = vi.fn<() => Observable<ThreatAlert>>();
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
            active_threats: 2, critical_alerts: 0, mttr_min: null, top_attack_type: 'Local check', blocked_indicators: 0,
          }),
          takeAlert,
          closeAlert,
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

  const firstCard = () => el.querySelector<HTMLElement>('.alert-card')!;
  const actionError = () => el.querySelector('.action-error')?.textContent?.trim() ?? null;
  const dialog = () => el.querySelector<HTMLElement>('[role="dialog"]');
  const reloads = () => fetchAlerts.mock.calls.filter(([opts]) => !opts?.includeDismissed).length;

  const take = () => {
    firstCard().querySelector<HTMLButtonElement>('.act-take')!.click();
    fixture.detectChanges();
  };
  const submitClose = (summary: string) => {
    firstCard().querySelector<HTMLButtonElement>('button[aria-haspopup="dialog"]')!.click();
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
    it('404: says the alert is gone and reloads the list', () => {
      takeAlert.mockReturnValueOnce(throwError(() => RECORDED['404']));
      take();
      expect(actionError()).toBe('This alert is no longer available; the list was reloaded');
      expect(reloads()).toBe(1);
    });

    it('429 (slowapi body, no detail): asks to wait, no reload', () => {
      takeAlert.mockReturnValueOnce(throwError(() => RECORDED['429']));
      take();
      expect(actionError()).toBe('Too many requests. Wait a moment, then try again.');
      expect(reloads()).toBe(0);
    });

    it('500 (plain text body): asks to try again, no reload', () => {
      takeAlert.mockReturnValueOnce(throwError(() => RECORDED['500']));
      take();
      expect(actionError()).toBe('Could not take the alert. Try again.');
      expect(reloads()).toBe(0);
    });
  });

  describe('Close', () => {
    it('404: closes the dialog, says the alert is gone and reloads the list', () => {
      closeAlert.mockReturnValueOnce(throwError(() => RECORDED['404']));
      submitClose('Known scanner');
      expect(dialog()).toBeNull();
      expect(actionError()).toBe('This alert is no longer available; the list was reloaded');
      expect(reloads()).toBe(1);
    });

    it.each([
      ['429', 'Too many requests. Wait a moment, then try again.'],
      ['500', 'Could not close the alert. Try again.'],
    ] as const)('%s: keeps the dialog and the typed summary, with the message inside it', (status, message) => {
      closeAlert.mockReturnValueOnce(throwError(() => RECORDED[status]));
      submitClose('Typed summary kept');
      expect(dialog()).not.toBeNull();
      expect(dialog()!.querySelector('textarea')!.value).toBe('Typed summary kept');
      expect(dialog()!.querySelector('.server-error')!.textContent!.trim()).toBe(message);
      expect(actionError()).toBeNull();
      expect(reloads()).toBe(0);
    });
  });
});
