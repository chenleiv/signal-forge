import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { EMPTY } from 'rxjs';

import { AlertDetailDrawerComponent } from './alert-detail-drawer.component';
import { ThreatStoreService } from '../../../core/services/threat-store.service';
import { ThreatAlert } from '../../../shared/models/threat.models';

function makeAlert(overrides: Partial<ThreatAlert> = {}): ThreatAlert {
  return {
    id: 'ALT-0001', source: 'behavioral', detection_source: 'behavioral_detection',
    type: 'RepeatedIP', severity: 'high', ip: '203.0.113.34',
    country: 'Germany', country_code: 'DE', affected_asset: 'Web Server',
    mitre_technique: 'T1071', confidence_score: 80, risk_score: 52,
    message: 'test', status: 'new', created_at: '2026-11-28T10:00:00Z', acknowledged_at: null,
    event_timeline: [],
    ...overrides,
  };
}

// Values as the server computes them: 25*.2 + 30*.2 + 60*.25 + 70*.15 + 80*.2 = 52.5
const FACTORS: ThreatAlert['risk_factors'] = {
  geo:             { value: 25, weight: 0.20, simulated: true },
  recent_activity: { value: 30, weight: 0.20, simulated: false },
  reputation:      { value: 60, weight: 0.25, simulated: true },
  asset:           { value: 70, weight: 0.15, simulated: true },
  confidence:      { value: 80, weight: 0.20, simulated: true },
};

describe('AlertDetailDrawerComponent risk factors', () => {
  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [AlertDetailDrawerComponent],
      providers: [
        { provide: Router, useValue: { navigate: () => Promise.resolve(true) } },
        { provide: ThreatStoreService, useValue: { createCaseFromAlert: () => EMPTY } },
      ],
    });
  });

  const render = (alert: ThreatAlert) => {
    const fixture = TestBed.createComponent(AlertDetailDrawerComponent);
    fixture.componentRef.setInput('alert', alert);
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  };

  const row = (el: HTMLElement, key: string) =>
    el.querySelector<HTMLElement>(`.factor-row[data-factor="${key}"]`);

  it('shows each factor with its own value and points, in a fixed order', () => {
    const el = render(makeAlert({ risk_factors: FACTORS }));
    const rows = [...el.querySelectorAll<HTMLElement>('.factor-row')];
    expect(rows.map(r => r.dataset['factor'])).toEqual(['geo', 'recent_activity', 'reputation', 'asset', 'confidence']);

    expect(row(el, 'reputation')!.querySelector('.factor-value')!.textContent!.trim()).toBe('60');
    expect(row(el, 'reputation')!.querySelector('.factor-points')!.textContent!.trim()).toBe('+15 pts');
    expect(row(el, 'asset')!.querySelector('.factor-points')!.textContent!.trim()).toBe('+11 pts');
  });

  it('draws each bar from the factor value, not from the total score', () => {
    const el = render(makeAlert({ risk_factors: FACTORS }));
    const width = (key: string) => row(el, key)!.querySelector<HTMLElement>('.factor-fill')!.style.width;
    expect(width('geo')).toBe('25%');
    expect(width('confidence')).toBe('80%');
  });

  it('labels simulated factors in visible text, and not recent activity', () => {
    const el = render(makeAlert({ risk_factors: FACTORS }));
    for (const key of ['geo', 'reputation', 'asset', 'confidence']) {
      expect(row(el, key)!.querySelector('.factor-sim')?.textContent).toContain('simulated');
    }
    expect(row(el, 'recent_activity')!.querySelector('.factor-sim')).toBeNull();
    expect(el.querySelector('.factor-note')?.textContent).toContain('placeholders, not lookups');
  });

  it('shows only the score when the server sent no factors', () => {
    const el = render(makeAlert());
    expect(el.querySelector('.risk-num')!.textContent!.trim()).toBe('52');
    expect(el.querySelectorAll('.factor-row').length).toBe(0);
    expect(el.querySelector('.factor-note')).toBeNull();
  });
});
