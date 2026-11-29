import { TestBed } from '@angular/core/testing';
import { computed, signal } from '@angular/core';
import { provideRouter } from '@angular/router';
import { of } from 'rxjs';

import { Alerts } from './alerts';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { ThreatAlert } from '../../shared/models/threat.models';

describe('Alerts: avg time to ack', () => {
  const setup = (mttr: number | null) => {
    const alerts = signal<ThreatAlert[]>([]);
    TestBed.configureTestingModule({
      imports: [Alerts],
      providers: [
        provideRouter([]),
        { provide: ThreatStoreService, useValue: {
          alerts,
          newAlertCount: computed(() => 0),
          fetchAlerts: () => of([]),
          fetchAlertSummary: () => of({
            active_threats: 0, critical_alerts: 0, mttr_min: mttr, top_attack_type: 'None', blocked_indicators: 0,
          }),
        } },
      ],
    });
    const fixture = TestBed.createComponent(Alerts);
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    const label = [...el.querySelectorAll('.metric-label')].find(l => l.textContent!.trim() === 'Avg time to ack')!;
    return label.parentElement!.querySelector('.metric-value')!;
  };

  it('shows a dash, and says why to screen readers, when nothing is acknowledged', () => {
    const value = setup(null);
    expect(value.querySelector('[aria-hidden="true"]')!.textContent).toBe('—');
    expect(value.querySelector('.sr-only')!.textContent).toBe('No acknowledged alerts');
    expect(value.textContent).not.toMatch(/\dm/);
  });

  it('shows minutes when alerts were acknowledged', () => {
    expect(setup(5).textContent!.trim()).toBe('5m');
  });

  it('shows 0m for an instant acknowledgment, not the dash', () => {
    expect(setup(0).textContent!.trim()).toBe('0m');
  });
});
