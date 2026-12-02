import { TestBed, ComponentFixture } from '@angular/core/testing';
import { computed, signal } from '@angular/core';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { Observable, of, throwError } from 'rxjs';

import { Alerts } from './alerts';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { AuthService } from '../../core/services/auth';
import { CurrentUser } from '../../core/auth/permissions';
import { AlertStatus, AlertVerdict, ThreatAlert } from '../../shared/models/threat.models';

/** Take and Close send the owner the card shows (null: unowned). When the
 *  server answers 409 because it changed, the list reloads and the reason
 *  is shown, through the existing refused-request path. */

const MIRA: CurrentUser = { username: 'mira', display_name: 'Mira Cohen', role: 'manager' };
const OWNER_CHANGED = "This alert's owner changed since you loaded it";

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

describe('Alerts: expected owner on Take and Close', () => {
  let alerts: ReturnType<typeof signal<ThreatAlert[]>>;
  let fetchAlerts: ReturnType<typeof vi.fn<(opts?: { includeDismissed?: boolean }) => Observable<ThreatAlert[]>>>;
  let takeAlert: ReturnType<typeof vi.fn<(id: string, expected: string | null) => Observable<ThreatAlert>>>;
  let closeAlert: ReturnType<typeof vi.fn<
    (id: string, v: AlertVerdict, s: string | null, expected: string | null) => Observable<ThreatAlert>>>;
  let fixture: ComponentFixture<Alerts>;
  let el: HTMLElement;

  const list = () => [makeAlert('ALT-NEW', 'new', 3), makeAlert('ALT-ALICE', 'acknowledged', 2, 'alice')];

  beforeEach(() => {
    alerts = signal<ThreatAlert[]>([]);
    fetchAlerts = vi.fn((opts?: { includeDismissed?: boolean }) => of(opts?.includeDismissed ? [] : list()));
    takeAlert = vi.fn((id: string) => of(makeAlert(id, 'acknowledged', 1, 'mira')));
    closeAlert = vi.fn((id: string) => of(makeAlert(id, 'dismissed', 1)));
    TestBed.configureTestingModule({
      imports: [Alerts],
      providers: [
        provideRouter([]),
        { provide: AuthService, useValue: { currentUser: signal<CurrentUser | null>(MIRA) } },
        { provide: ThreatStoreService, useValue: {
          alerts,
          newAlertCount: computed(() => alerts().filter(a => a.status === 'new').length),
          fetchAlerts,
          fetchAlertSummary: () => of({
            active_threats: 2, critical_alerts: 0, mttr_min: null, top_attack_type: 'RepeatedIP', blocked_indicators: 0,
          }),
          takeAlert,
          closeAlert,
        } },
      ],
    });
    fixture = TestBed.createComponent(Alerts);
    document.body.appendChild(fixture.nativeElement);
    fixture.detectChanges();
    fixture.detectChanges();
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

  const openTab = (name: string) => {
    [...el.querySelectorAll<HTMLButtonElement>('[role="tab"]')].find(t => t.textContent!.includes(name))!.click();
    fixture.detectChanges();
  };
  const showAll = () => {
    [...el.querySelectorAll<HTMLButtonElement>('.view-toggle .view-btn')]
      .find(b => b.textContent!.trim().startsWith('All'))!.click();
    fixture.detectChanges();
  };
  const openInvestigationAll = () => { openTab('Investigation'); showAll(); };
  const openClose = (id: string) => {
    card(id).querySelector<HTMLButtonElement>('.act-close')!.click();
    fixture.detectChanges();
  };
  const confirmClose = () => {
    dialog()!.querySelector<HTMLInputElement>('input[type="radio"]')!.click();
    fixture.detectChanges();
    dialog()!.querySelector<HTMLButtonElement>('.dlg-confirm')!.click();
    fixture.detectChanges();
  };

  it('Take on a new alert sends null', () => {
    card('ALT-NEW').querySelector<HTMLButtonElement>('.act-take')!.click();
    expect(takeAlert).toHaveBeenCalledWith('ALT-NEW', null);
  });

  it('Take over sends the owner shown on the card', () => {
    openInvestigationAll();
    card('ALT-ALICE').querySelector<HTMLButtonElement>('.act-take')!.click();
    expect(takeAlert).toHaveBeenCalledWith('ALT-ALICE', 'alice');
  });

  it('Close on a new alert sends null', () => {
    openClose('ALT-NEW');
    confirmClose();
    expect(closeAlert).toHaveBeenCalledWith('ALT-NEW', expect.any(String), null, null);
  });

  it('Close sends the owner shown when the dialog opened, even if a poll changed it', () => {
    openInvestigationAll();
    openClose('ALT-ALICE');
    alerts.set([makeAlert('ALT-NEW', 'new', 3), makeAlert('ALT-ALICE', 'acknowledged', 2, 'bob')]);
    fixture.detectChanges();
    confirmClose();
    expect(closeAlert.mock.calls[0][3]).toBe('alice');
  });

  it('a 409 on Take shows the reason and reloads the list and the Closed tab', () => {
    takeAlert.mockReturnValueOnce(throwError(() => new HttpErrorResponse({ status: 409, error: { detail: OWNER_CHANGED } })));
    card('ALT-NEW').querySelector<HTMLButtonElement>('.act-take')!.click();
    fixture.detectChanges();
    expect(actionError()).toBe(OWNER_CHANGED);
    expect(reloads()).toBe(1);
    expect(closedReloads()).toBe(1);
  });

  it('a 409 on Close closes the dialog, shows the reason and reloads', () => {
    closeAlert.mockReturnValueOnce(throwError(() => new HttpErrorResponse({ status: 409, error: { detail: OWNER_CHANGED } })));
    openClose('ALT-NEW');
    confirmClose();
    expect(dialog()).toBeNull();
    expect(actionError()).toBe(OWNER_CHANGED);
    expect(reloads()).toBe(1);
  });
});
