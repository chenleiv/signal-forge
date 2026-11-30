import { TestBed } from '@angular/core/testing';
import { computed, signal } from '@angular/core';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { Observable, of, throwError } from 'rxjs';

import { Alerts } from './alerts';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { AuthService } from '../../core/services/auth';
import { CurrentUser } from '../../core/auth/permissions';
import { AlertStatus, ThreatAlert } from '../../shared/models/threat.models';

/** Take with an owner, and the Investigation tab's Mine/All view. */

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };
const MIRA: CurrentUser = { username: 'mira', display_name: 'Mira Cohen', role: 'manager' };

function makeAlert(id: string, status: AlertStatus, owner: string | null = null): ThreatAlert {
  return {
    id, source: 'behavioral', detection_source: 'behavioral_detection',
    type: 'RepeatedIP', severity: 'high', ip: '203.0.113.34',
    country: 'Germany', country_code: 'DE', affected_asset: 'Web Server',
    mitre_technique: 'T1071', confidence_score: 80, risk_score: 60,
    message: `alert ${id}`, status, created_at: '2026-11-28T10:00:00Z',
    acknowledged_at: status === 'acknowledged' ? '2026-11-28T10:05:00Z' : null,
    owner, event_timeline: [],
  };
}

describe('Alerts: Take with an owner, Mine and All', () => {
  let alerts: ReturnType<typeof signal<ThreatAlert[]>>;
  let user: ReturnType<typeof signal<CurrentUser | null>>;
  let active: ThreatAlert[];
  let takeAlert: (id: string) => Observable<ThreatAlert>;
  let fetchCount: number;

  beforeEach(() => {
    active = [
      makeAlert('ALT-1', 'new'),
      makeAlert('ALT-2', 'acknowledged', 'alice'),
      makeAlert('ALT-3', 'acknowledged', 'bob'),
      makeAlert('ALT-4', 'acknowledged', 'bob'),
    ];
    alerts = signal<ThreatAlert[]>([]);
    user = signal<CurrentUser | null>(ALICE);
    fetchCount = 0;
    takeAlert = (id: string) => of({ ...makeAlert(id, 'acknowledged', user()!.username) });
    TestBed.configureTestingModule({
      imports: [Alerts],
      providers: [
        provideRouter([]),
        { provide: AuthService, useValue: { currentUser: user } },
        { provide: ThreatStoreService, useValue: {
          alerts,
          newAlertCount: computed(() => alerts().filter(a => a.status === 'new').length),
          fetchAlerts: (opts?: { includeDismissed?: boolean }) => {
            if (!opts?.includeDismissed) fetchCount++;
            return of(active);
          },
          fetchAlertSummary: () => of({
            active_threats: 4, critical_alerts: 0, mttr_min: 5, top_attack_type: 'RepeatedIP', blocked_indicators: 0,
          }),
          takeAlert: (id: string) => takeAlert(id),
          dismissAlert: (id: string) => of({ ...makeAlert(id, 'dismissed') }),
        } },
      ],
    });
  });

  const render = () => {
    const fixture = TestBed.createComponent(Alerts);
    fixture.detectChanges();
    return fixture;
  };
  const tab = (el: HTMLElement, label: string) =>
    [...el.querySelectorAll<HTMLButtonElement>('[role="tab"]')].find(t => t.textContent!.trim().startsWith(label))!;
  const viewBtn = (el: HTMLElement, label: string) =>
    [...el.querySelectorAll<HTMLButtonElement>('.view-toggle .view-btn')].find(b => b.textContent!.trim().startsWith(label))!;
  const count = (b: HTMLElement) => b.querySelector('.tab-count')!.textContent!.trim();
  const messages = (el: HTMLElement) =>
    [...el.querySelectorAll('.alert-card .alert-message')].map(m => m.textContent!.trim());
  const card = (el: HTMLElement, id: string) =>
    [...el.querySelectorAll<HTMLElement>('.alert-card')].find(c => c.textContent!.includes(`alert ${id}`))!;
  const openInvestigation = () => {
    const fixture = render();
    const el = fixture.nativeElement as HTMLElement;
    tab(el, 'Investigation').click();
    fixture.detectChanges();
    return { fixture, el };
  };

  describe('Mine and All', () => {
    it('Investigation starts on Mine and lists only alerts the current user owns', () => {
      const { el } = openInvestigation();
      expect(viewBtn(el, 'Mine').getAttribute('aria-pressed')).toBe('true');
      expect(viewBtn(el, 'All').getAttribute('aria-pressed')).toBe('false');
      expect(messages(el)).toEqual(['alert ALT-2']);
    });

    it('All lists every alert under investigation', () => {
      const { fixture, el } = openInvestigation();
      viewBtn(el, 'All').click();
      fixture.detectChanges();
      expect(viewBtn(el, 'All').getAttribute('aria-pressed')).toBe('true');
      expect(messages(el)).toEqual(['alert ALT-2', 'alert ALT-3', 'alert ALT-4']);
    });

    it('counts Mine and All, and the tab count stays the total with either view', () => {
      const { fixture, el } = openInvestigation();
      expect(count(viewBtn(el, 'Mine'))).toBe('1');
      expect(count(viewBtn(el, 'All'))).toBe('3');
      expect(count(tab(el, 'Investigation'))).toBe('3');
      viewBtn(el, 'All').click();
      fixture.detectChanges();
      expect(count(tab(el, 'Investigation'))).toBe('3');
      expect(count(tab(el, 'Main'))).toBe('1');
    });

    it('does not show unowned taken alerts under Mine', () => {
      active = [makeAlert('ALT-9', 'acknowledged', null)];
      const { el } = openInvestigation();
      expect(messages(el)).toEqual([]);
      expect(count(viewBtn(el, 'All'))).toBe('1');
    });

    it('an empty Mine says how many others own, and Show all opens All', () => {
      user.set({ ...ALICE, username: 'carol' });
      const { fixture, el } = openInvestigation();
      const empty = el.querySelector('.empty-state')!;
      expect(empty.textContent).toContain('no alerts owned by you · 3 owned by others');
      empty.querySelector<HTMLButtonElement>('.show-all')!.click();
      fixture.detectChanges();
      expect(messages(el)).toEqual(['alert ALT-2', 'alert ALT-3', 'alert ALT-4']);
    });

    it('shows the toggle only on Investigation; Main and Closed are unaffected', () => {
      const fixture = render();
      const el = fixture.nativeElement as HTMLElement;
      expect(el.querySelector('.view-toggle')).toBeNull();
      expect(messages(el)).toEqual(['alert ALT-1']);
      tab(el, 'Closed').click();
      fixture.detectChanges();
      expect(el.querySelector('.view-toggle')).toBeNull();
    });

    it('starts on Mine again when the page opens again', () => {
      const first = openInvestigation();
      viewBtn(first.el, 'All').click();
      first.fixture.destroy();
      const { el } = openInvestigation();
      expect(viewBtn(el, 'Mine').getAttribute('aria-pressed')).toBe('true');
    });
  });

  describe('Take', () => {
    it('names the action Take, with an aria-label and a tooltip', () => {
      const el = render().nativeElement as HTMLElement;
      const btn = card(el, 'ALT-1').querySelector<HTMLButtonElement>('.act-take')!;
      expect(btn.textContent!.trim()).toBe('Take');
      expect(btn.getAttribute('aria-label')).toBe('Take alert RepeatedIP from 203.0.113.34');
      expect(btn.getAttribute('title')).toContain('you become its owner');
      expect(el.textContent).not.toContain('Acknowledge');
    });

    it('a taken alert leaves Main and appears under Mine with the owner', () => {
      const fixture = render();
      const el = fixture.nativeElement as HTMLElement;
      card(el, 'ALT-1').querySelector<HTMLButtonElement>('.act-take')!.click();
      fixture.detectChanges();
      expect(messages(el)).toEqual([]);
      tab(el, 'Investigation').click();
      fixture.detectChanges();
      expect(messages(el)).toEqual(['alert ALT-1', 'alert ALT-2']);
      expect(card(el, 'ALT-1').querySelector('.owner-indicator')!.textContent!.replace(/\s+/g, ' ').trim())
        .toBe('Owner: alice (you)');
    });

    it('an analyst sees the owner but no Take over or Dismiss on someone else\'s alert', () => {
      const { fixture, el } = openInvestigation();
      viewBtn(el, 'All').click();
      fixture.detectChanges();
      const other = card(el, 'ALT-3');
      expect(other.querySelector('.owner-indicator')!.textContent!.trim()).toBe('Owner: bob');
      expect(other.querySelector('.act-take')).toBeNull();
      expect(other.querySelector('.act-dismiss')).toBeNull();
      const own = card(el, 'ALT-2');
      expect(own.querySelector('.act-take')).toBeNull();          // already theirs
      expect(own.querySelector('.act-dismiss')).not.toBeNull();
    });

    it('a manager can take over and dismiss someone else\'s alert', () => {
      user.set(MIRA);
      const { fixture, el } = openInvestigation();
      viewBtn(el, 'All').click();
      fixture.detectChanges();
      const other = card(el, 'ALT-3');
      const over = other.querySelector<HTMLButtonElement>('.act-take')!;
      expect(over.textContent!.trim()).toBe('Take over');
      expect(over.getAttribute('aria-label')).toBe('Take over alert RepeatedIP from 203.0.113.34 from bob');
      expect(other.querySelector('.act-dismiss')).not.toBeNull();
      over.click();
      fixture.detectChanges();
      expect(card(el, 'ALT-3').querySelector('.owner-indicator')!.textContent!.replace(/\s+/g, ' ').trim())
        .toBe('Owner: mira (you)');
    });

    it('a refused take shows the server reason and reloads the list', () => {
      takeAlert = () => throwError(() => new HttpErrorResponse({
        status: 403, error: { detail: "Only the alert's owner, a manager or an admin can change this alert" },
      }));
      const fixture = render();
      const el = fixture.nativeElement as HTMLElement;
      const before = fetchCount;
      card(el, 'ALT-1').querySelector<HTMLButtonElement>('.act-take')!.click();
      fixture.detectChanges();
      expect(el.querySelector('[role="alert"].action-error')!.textContent!.trim())
        .toBe("Only the alert's owner, a manager or an admin can change this alert");
      expect(fetchCount).toBe(before + 1);
    });
  });
});
