import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { EMPTY } from 'rxjs';

import { AlertDetailDrawerComponent, allocatePoints } from './alert-detail-drawer.component';
import { ThreatStoreService } from '../../../core/services/threat-store.service';
import { ThreatAlert } from '../../../shared/models/threat.models';

const WEIGHTS = { geo: 0.20, recent_activity: 0.20, reputation: 0.25, asset: 0.15, confidence: 0.20 } as const;
type Key = keyof typeof WEIGHTS;

function factors(values: Record<Key, number>): ThreatAlert['risk_factors'] {
  const out = {} as NonNullable<ThreatAlert['risk_factors']>;
  for (const key of Object.keys(WEIGHTS) as Key[]) {
    out[key] = { value: values[key], weight: WEIGHTS[key], simulated: key !== 'recent_activity' };
  }
  return out;
}

function makeAlert(riskScore: number, values: Record<Key, number>): ThreatAlert {
  return {
    id: 'ALT-0001', source: 'behavioral', detection_source: 'behavioral_detection',
    type: 'RepeatedIP', severity: 'high', ip: '203.0.113.34',
    country: 'Germany', country_code: 'DE', affected_asset: 'Web Server',
    mitre_technique: 'T1071', confidence_score: values.confidence, risk_score: riskScore,
    message: 'test', status: 'new', created_at: '2026-11-28T10:00:00Z', acknowledged_at: null,
    event_timeline: [], risk_factors: factors(values),
  };
}

describe('allocatePoints', () => {
  it('adds up to the target, giving the missing points to the largest fractions', () => {
    // Floors add up to 69; the three missing points go to .8, .8 and the first .5.
    expect(allocatePoints([3.2, 19.8, 21.5, 13.5, 13.8], 72)).toEqual([3, 20, 22, 13, 14]);
  });

  it('breaks a tie between equal fractions in favour of the earlier row', () => {
    expect(allocatePoints([1.5, 1.5], 3)).toEqual([2, 1]);
  });

  it('leaves whole shares alone', () => {
    expect(allocatePoints([5, 6, 15, 10.5, 16], 52)).toEqual([5, 6, 15, 10, 16]);
  });

  it('falls back to rounding each share when the target is out of reach', () => {
    expect(allocatePoints([5.6, 6.6], 40)).toEqual([6, 7]);
    expect(allocatePoints([5.6, 6.6], 2)).toEqual([6, 7]);
  });
});

describe('AlertDetailDrawerComponent factor points', () => {
  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [AlertDetailDrawerComponent],
      providers: [
        { provide: Router, useValue: { navigate: () => Promise.resolve(true) } },
        { provide: ThreatStoreService, useValue: { createCaseFromAlert: () => EMPTY } },
      ],
    });
  });

  const shownPoints = (alert: ThreatAlert) => {
    const fixture = TestBed.createComponent(AlertDetailDrawerComponent);
    fixture.componentRef.setInput('alert', alert);
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    return [...el.querySelectorAll('.factor-points')].map(p => Number(p.textContent!.replace(/[^\d]/g, '')));
  };

  // Values seen on the live demo: rows rounded on their own added up to 73 and 59.
  it.each([
    [72, { geo: 15, recent_activity: 99, reputation: 86, asset: 90, confidence: 69 }],
    [58, { geo: 45, recent_activity: 99, reputation: 0, asset: 80, confidence: 86 }],
    [60, { geo: 60, recent_activity: 42, reputation: 49, asset: 75, confidence: 80 }],
    [52, { geo: 25, recent_activity: 30, reputation: 60, asset: 70, confidence: 80 }],
  ])('shows points that add up to the risk score %i', (score, values) => {
    const points = shownPoints(makeAlert(score, values));
    expect(points.length).toBe(5);
    expect(points.reduce((a, b) => a + b, 0)).toBe(score);
  });
});
