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

describe('Alerts: acknowledgment label and dismissed alerts', () => {
  const active = [makeAlert('ALT-1', 'new'), makeAlert('ALT-2', 'acknowledged')];
  const withDismissed = [...active, makeAlert('ALT-3', 'dismissed')];
  let alerts: ReturnType<typeof signal<ThreatAlert[]>>;
  let fetchAlerts: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    alerts = signal<ThreatAlert[]>([]);
    fetchAlerts = vi.fn((opts?: { includeDismissed?: boolean }) => of(opts?.includeDismissed ? withDismissed : active));
    TestBed.configureTestingModule({
      imports: [Alerts],
      providers: [
        provideRouter([]),
        { provide: ThreatStoreService, useValue: {
          alerts,
          newAlertCount: computed(() => alerts().filter(a => a.status === 'new').length),
          fetchAlerts,
          fetchAlertSummary: () => of({
            active_threats: 2, critical_alerts: 0, mttr_min: 5, top_attack_type: 'RepeatedIP', blocked_indicators: 0,
          }),
        } },
      ],
    });
  });

  const render = () => {
    const fixture = TestBed.createComponent(Alerts);
    fixture.detectChanges();
    return fixture;
  };

  const ids = (el: HTMLElement) =>
    [...el.querySelectorAll('.alert-card .alert-message')].map(m => m.textContent!.trim());

  const statusButton = (el: HTMLElement, text: string) =>
    [...el.querySelectorAll<HTMLButtonElement>('.filter-btn')].find(b => b.textContent!.trim().startsWith(text))!;

  it('calls the acknowledgment metric what it measures', () => {
    const el = render().nativeElement as HTMLElement;
    const labels = [...el.querySelectorAll('.metric-label')].map(l => l.textContent!.trim());
    expect(labels).toContain('Avg time to ack');
    expect(labels).not.toContain('Avg MTTR');
  });

  it('lists only dismissed alerts under Dismissed, read-only', () => {
    const fixture = render();
    const el = fixture.nativeElement as HTMLElement;
    expect(ids(el)).toEqual(['alert ALT-1', 'alert ALT-2']);

    statusButton(el, 'Dismissed').click();
    fixture.detectChanges();

    expect(fetchAlerts).toHaveBeenLastCalledWith({ includeDismissed: true });
    expect(ids(el)).toEqual(['alert ALT-3']);
    const card = el.querySelector('.alert-card')!;
    expect(card.querySelectorAll('.act-btn').length).toBe(0);
    expect(card.querySelector('.dismissed-indicator')?.textContent).toContain('Dismissed');
  });

  it('leaves the shared alert list without dismissed alerts', () => {
    const fixture = render();
    statusButton(fixture.nativeElement, 'Dismissed').click();
    fixture.detectChanges();
    expect(alerts().map(a => a.id)).toEqual(['ALT-1', 'ALT-2']);
  });

  it('returns to active alerts from the All filter', () => {
    const fixture = render();
    const el = fixture.nativeElement as HTMLElement;
    statusButton(el, 'Dismissed').click();
    fixture.detectChanges();
    statusButton(el, 'All').click();
    fixture.detectChanges();
    expect(ids(el)).toEqual(['alert ALT-1', 'alert ALT-2']);
  });
});
