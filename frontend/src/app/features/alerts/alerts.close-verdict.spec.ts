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

/** Close with a verdict: the Close action opens a dialog; the Closed tab
 *  shows each alert's verdict, summary and who closed it. */

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };

function makeAlert(id: string, status: AlertStatus, extra: Partial<ThreatAlert> = {}): ThreatAlert {
  return {
    id, source: 'behavioral', detection_source: 'behavioral_detection',
    type: 'RepeatedIP', severity: 'high', ip: '203.0.113.34',
    country: 'Germany', country_code: 'DE', affected_asset: 'Web Server',
    mitre_technique: 'T1071', confidence_score: 80, risk_score: 60,
    message: `alert ${id}`, status, created_at: '2026-11-28T10:00:00Z',
    acknowledged_at: null, owner: null, event_timeline: [],
    ...extra,
  };
}

describe('Alerts: Close with a verdict', () => {
  let alerts: ReturnType<typeof signal<ThreatAlert[]>>;
  let closed: ThreatAlert[];
  let closeAlert: ReturnType<typeof vi.fn<(id: string, v: AlertVerdict, s: string | null) => Observable<ThreatAlert>>>;
  let fixture: ComponentFixture<Alerts>;
  let el: HTMLElement;

  beforeEach(() => {
    alerts = signal<ThreatAlert[]>([]);
    closed = [
      makeAlert('ALT-8', 'dismissed', {
        verdict: 'false_positive', summary: 'Known backup job <b>not bold</b>',
        closed_by: 'mira', closed_at: new Date(Date.now() - 5 * 60_000).toISOString(),
      }),
      makeAlert('ALT-9', 'dismissed', { closed_by: null, closed_at: null }),   // closed by an API client, no verdict
    ];
    const active = [makeAlert('ALT-1', 'new'), makeAlert('ALT-2', 'acknowledged', { owner: 'alice' })];
    // Like the server: a closed alert is listed again with include_dismissed.
    closeAlert = vi.fn((id: string, verdict: AlertVerdict, summary: string | null) => {
      const done = makeAlert(id, 'dismissed', { verdict, summary, closed_by: 'alice', closed_at: new Date().toISOString() });
      closed = [done, ...closed];
      return of(done);
    });
    TestBed.configureTestingModule({
      imports: [Alerts],
      providers: [
        provideRouter([]),
        { provide: AuthService, useValue: { currentUser: signal<CurrentUser | null>(ALICE) } },
        { provide: ThreatStoreService, useValue: {
          alerts,
          newAlertCount: computed(() => alerts().filter(a => a.status === 'new').length),
          fetchAlerts: (opts?: { includeDismissed?: boolean }) => of(opts?.includeDismissed ? [...active, ...closed] : active),
          fetchAlertSummary: () => of({
            active_threats: 2, critical_alerts: 0, mttr_min: 5, top_attack_type: 'RepeatedIP', blocked_indicators: 0,
          }),
          takeAlert: (id: string) => of(makeAlert(id, 'acknowledged', { owner: 'alice' })),
          closeAlert: (id: string, v: AlertVerdict, s: string | null) => closeAlert(id, v, s),
        } },
      ],
    });
    fixture = TestBed.createComponent(Alerts);
    document.body.appendChild(fixture.nativeElement);
    fixture.detectChanges();
    el = fixture.nativeElement as HTMLElement;
  });

  afterEach(() => fixture.nativeElement.remove());

  const tab = (label: string) =>
    [...el.querySelectorAll<HTMLButtonElement>('[role="tab"]')].find(t => t.textContent!.trim().startsWith(label))!;
  const count = (label: string) => tab(label).querySelector('.tab-count')!.textContent!.trim();
  const card = (id: string) =>
    [...el.querySelectorAll<HTMLElement>('.alert-card')].find(c => c.textContent!.includes(`alert ${id}`))!;
  const dialog = () => el.querySelector<HTMLElement>('[role="dialog"]');
  const closeBtn = (id: string) => card(id).querySelector<HTMLButtonElement>('.act-dismiss')!;
  const openDialog = (id = 'ALT-1') => {
    const btn = closeBtn(id);
    btn.focus();
    btn.click();
    fixture.detectChanges();
    return btn;
  };
  const chooseAndSubmit = (verdictIndex: number, summary: string) => {
    dialog()!.querySelectorAll<HTMLInputElement>('input[type="radio"]')[verdictIndex].click();
    const ta = dialog()!.querySelector('textarea')!;
    ta.value = summary;
    ta.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    dialog()!.querySelector<HTMLButtonElement>('.dlg-confirm')!.click();
    fixture.detectChanges();
  };

  it('labels the action Close, not Dismiss', () => {
    const btn = closeBtn('ALT-1');
    expect(btn.textContent!.trim()).toBe('Close');
    expect(btn.getAttribute('aria-label')).toBe('Close alert RepeatedIP from 203.0.113.34');
    expect(btn.getAttribute('aria-haspopup')).toBe('dialog');
    expect(el.textContent).not.toContain('Dismiss');
  });

  it('opens the dialog without opening the alert drawer', () => {
    openDialog();
    expect(dialog()).not.toBeNull();
    expect(dialog()!.textContent).toContain('alert ALT-1');
    expect(el.querySelector('app-alert-detail-drawer')).toBeNull();
    expect(closeAlert).not.toHaveBeenCalled();
  });

  it('returns focus to the Close button when cancelled with Escape', async () => {
    const btn = openDialog();
    dialog()!.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    fixture.detectChanges();
    await fixture.whenStable();
    expect(dialog()).toBeNull();
    expect(document.activeElement).toBe(btn);
  });

  it('sends the verdict and summary, then moves the alert to Closed', async () => {
    openDialog();
    chooseAndSubmit(0, '  Confirmed brute force  ');
    expect(closeAlert).toHaveBeenCalledWith('ALT-1', 'true_positive', 'Confirmed brute force');
    await fixture.whenStable();
    expect(dialog()).toBeNull();
    expect(count('Main')).toBe('0');
    expect(count('Closed')).toBe('3');
    // The card is gone, so focus goes to the list rather than to <body>.
    expect(document.activeElement).toBe(el.querySelector('#alerts-tabpanel'));

    tab('Closed').click();
    fixture.detectChanges();
    const c = card('ALT-1');
    expect(c.querySelector('.verdict-badge')!.textContent!.trim()).toBe('True positive');
    expect(c.querySelector('.close-summary')!.textContent!.trim()).toBe('Confirmed brute force');
  });

  it('keeps the dialog open with the reason on a 422', () => {
    closeAlert.mockReturnValueOnce(throwError(() => new HttpErrorResponse({
      status: 422, error: { detail: [{ msg: 'Value error, summary cannot contain control characters' }] },
    })));
    openDialog();
    chooseAndSubmit(2, 'ok');
    expect(dialog()).not.toBeNull();
    expect(dialog()!.querySelector('.server-error')!.textContent).toContain('summary cannot contain control characters');
    expect(count('Main')).toBe('1');
  });

  it('closes the dialog and shows the reason on a 409', () => {
    closeAlert.mockReturnValueOnce(throwError(() => new HttpErrorResponse({
      status: 409, error: { detail: 'This alert is closed' },
    })));
    openDialog();
    chooseAndSubmit(1, '');
    expect(dialog()).toBeNull();
    expect(el.querySelector('.action-error')!.textContent).toContain('This alert is closed');
  });

  it('shows each closed alert\'s verdict, summary and who closed it', () => {
    tab('Closed').click();
    fixture.detectChanges();
    const fp = card('ALT-8');
    expect(fp.querySelector('.dismissed-indicator')!.textContent!.trim()).toBe('Closed');
    expect(fp.querySelector('.verdict-badge')!.textContent!.trim()).toBe('False positive');
    expect(fp.querySelector('.closed-by')!.textContent!.replace(/\s+/g, ' ').trim()).toBe('Closed by mira · 5m ago');
    // Text, never markup.
    expect(fp.querySelector('.close-summary')!.textContent).toBe('Known backup job <b>not bold</b>');
    expect(fp.querySelector('.close-summary b')).toBeNull();
    expect(fp.querySelectorAll('.act-btn').length).toBe(0);

    const none = card('ALT-9');
    expect(none.querySelector('.verdict-badge')!.textContent!.trim()).toBe('No verdict');
    expect(none.querySelector('.closed-by')!.textContent!.trim()).toBe('Closed by unknown');
    expect(none.querySelector('.close-summary')).toBeNull();
  });

  it('shows no close details on active alerts', () => {
    expect(card('ALT-1').querySelector('.close-details')).toBeNull();
  });
});
