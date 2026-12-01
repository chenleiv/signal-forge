import { TestBed } from '@angular/core/testing';
import { computed, signal } from '@angular/core';
import { provideRouter } from '@angular/router';
import { of } from 'rxjs';

import { Alerts } from './alerts';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { AlertStatus, ThreatAlert } from '../../shared/models/threat.models';

function makeAlert(id: string, status: AlertStatus): ThreatAlert {
  return {
    id, source: 'behavioral', detection_source: 'behavioral_detection',
    type: 'RepeatedIP', severity: 'high', ip: '203.0.113.34',
    country: 'Germany', country_code: 'DE', affected_asset: 'Web Server',
    mitre_technique: 'T1071', confidence_score: 80, risk_score: 60,
    message: `alert ${id}`, status, created_at: '2026-11-28T10:00:00Z',
    acknowledged_at: status === 'acknowledged' ? '2026-11-28T10:05:00Z' : null,
    event_timeline: [],
  };
}

describe('Alerts: Main, Investigation and Closed tabs', () => {
  const active = [makeAlert('ALT-1', 'new'), makeAlert('ALT-2', 'new'), makeAlert('ALT-3', 'acknowledged')];
  const closed = [makeAlert('ALT-4', 'dismissed')];
  let alerts: ReturnType<typeof signal<ThreatAlert[]>>;

  beforeEach(() => {
    alerts = signal<ThreatAlert[]>([]);
    TestBed.configureTestingModule({
      imports: [Alerts],
      providers: [
        provideRouter([]),
        { provide: ThreatStoreService, useValue: {
          alerts,
          newAlertCount: computed(() => alerts().filter(a => a.status === 'new').length),
          fetchAlerts: (opts?: { includeDismissed?: boolean }) =>
            of(opts?.includeDismissed ? [...active, ...closed] : active),
          fetchAlertSummary: () => of({
            active_threats: 3, critical_alerts: 0, mttr_min: 5, top_attack_type: 'RepeatedIP', blocked_indicators: 0,
          }),
          takeAlert: (id: string) => of({ ...makeAlert(id, 'acknowledged') }),
          closeAlert: (id: string) => of({ ...makeAlert(id, 'dismissed') }),
        } },
      ],
    });
  });

  const render = () => {
    const fixture = TestBed.createComponent(Alerts);
    fixture.detectChanges();
    return fixture;
  };

  const tabs = (el: HTMLElement) => [...el.querySelectorAll<HTMLButtonElement>('[role="tablist"] [role="tab"]')];
  const tab = (el: HTMLElement, label: string) => tabs(el).find(t => t.textContent!.trim().startsWith(label))!;
  const count = (t: HTMLElement) => t.querySelector('.tab-count')?.textContent?.trim();
  const messages = (el: HTMLElement) =>
    [...el.querySelectorAll('.alert-card .alert-message')].map(m => m.textContent!.trim());

  it('shows three tabs in a tablist, each with its count', () => {
    const el = render().nativeElement as HTMLElement;
    expect(tabs(el).map(t => t.textContent!.trim().split(/\s+/)[0])).toEqual(['Main', 'Investigation', 'Closed']);
    expect(count(tab(el, 'Main'))).toBe('2');
    expect(count(tab(el, 'Investigation'))).toBe('1');
    expect(count(tab(el, 'Closed'))).toBe('1');
  });

  it('starts on Main with new alerts, and links the panel to the selected tab', () => {
    const el = render().nativeElement as HTMLElement;
    expect(messages(el)).toEqual(['alert ALT-1', 'alert ALT-2']);
    expect(tabs(el).map(t => t.getAttribute('aria-selected'))).toEqual(['true', 'false', 'false']);
    expect(tabs(el).map(t => t.tabIndex)).toEqual([0, -1, -1]);
    const panel = el.querySelector('[role="tabpanel"]')!;
    expect(panel.getAttribute('aria-labelledby')).toBe(tab(el, 'Main').id);
    expect(tab(el, 'Main').getAttribute('aria-controls')).toBe(panel.id);
  });

  it('lists acknowledged alerts under Investigation', () => {
    const fixture = render();
    const el = fixture.nativeElement as HTMLElement;
    tab(el, 'Investigation').click();
    fixture.detectChanges();
    [...el.querySelectorAll<HTMLButtonElement>('.view-toggle .view-btn')].find(b => b.textContent!.trim().startsWith('All'))!.click();
    fixture.detectChanges();
    expect(messages(el)).toEqual(['alert ALT-3']);
    expect(tab(el, 'Investigation').getAttribute('aria-selected')).toBe('true');
    expect(el.querySelector('[role="tabpanel"]')!.getAttribute('aria-labelledby')).toBe(tab(el, 'Investigation').id);
  });

  it('moves between tabs with the arrow, Home and End keys, and focuses the new tab', () => {
    const fixture = render();
    const el = fixture.nativeElement as HTMLElement;
    document.body.appendChild(el);
    // Keys go to the focused tab, the selected one (roving tabindex).
    const press = (key: string) => {
      const focused = tabs(el).find(t => t.tabIndex === 0)!;
      focused.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }));
      fixture.detectChanges();
    };
    const selected = () => tabs(el).find(t => t.getAttribute('aria-selected') === 'true')!.textContent!.trim().split(/\s+/)[0];

    press('ArrowRight');
    expect(selected()).toBe('Investigation');
    expect(document.activeElement).toBe(tab(el, 'Investigation'));
    press('ArrowRight');
    expect(selected()).toBe('Closed');
    press('ArrowRight');
    expect(selected()).toBe('Main');
    press('ArrowLeft');
    expect(selected()).toBe('Closed');
    press('Home');
    expect(selected()).toBe('Main');
    press('End');
    expect(selected()).toBe('Closed');
    expect(document.activeElement).toBe(tab(el, 'Closed'));
    el.remove();
  });

  it('moves an acknowledged alert from Main to Investigation', () => {
    const fixture = render();
    const el = fixture.nativeElement as HTMLElement;
    el.querySelector<HTMLButtonElement>('.act-take')!.click();
    fixture.detectChanges();
    expect(messages(el)).toEqual(['alert ALT-2']);
    expect(count(tab(el, 'Main'))).toBe('1');
    expect(count(tab(el, 'Investigation'))).toBe('2');
  });

  it('moves a dismissed alert to Closed without a reload', () => {
    const fixture = render();
    const el = fixture.nativeElement as HTMLElement;
    el.querySelector<HTMLButtonElement>('.act-dismiss')!.click();
    fixture.detectChanges();
    // Close opens a dialog: choose a verdict and confirm.
    el.querySelector<HTMLInputElement>('[role="dialog"] input[type="radio"]')!.click();
    el.querySelector<HTMLButtonElement>('[role="dialog"] .dlg-confirm')!.click();
    fixture.detectChanges();
    expect(count(tab(el, 'Main'))).toBe('1');
    expect(count(tab(el, 'Closed'))).toBe('2');
  });

  it('says which queue is empty', () => {
    alerts.set([]);
    const fixture = TestBed.createComponent(Alerts);
    TestBed.inject(ThreatStoreService).fetchAlerts = () => of([]);
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    const empty = () => el.querySelector('.empty-state')!.textContent!.trim();
    expect(empty()).toContain('no new alerts');
    tab(el, 'Investigation').click();
    fixture.detectChanges();
    expect(empty()).toBe('no alerts owned by you');
    [...el.querySelectorAll<HTMLButtonElement>('.view-toggle .view-btn')].find(b => b.textContent!.trim().startsWith('All'))!.click();
    fixture.detectChanges();
    expect(empty()).toBe('no alerts under investigation');
    tab(el, 'Closed').click();
    fixture.detectChanges();
    expect(empty()).toBe('no closed alerts');
  });
});
