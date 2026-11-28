import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { EMPTY } from 'rxjs';

import { AlertDetailDrawerComponent } from './alert-detail-drawer.component';
import { ThreatStoreService } from '../../../core/services/threat-store.service';
import { ThreatAlert } from '../../../shared/models/threat.models';

const IP = '203.0.113.34';

function makeAlert(ip: string | null): ThreatAlert {
  return {
    id: 'ALT-0002', source: 'rule', detection_source: 'sigma_rule',
    type: 'SQLi', severity: 'critical', ip,
    country: 'Germany', country_code: 'DE', affected_asset: 'Database Server',
    mitre_technique: 'T1190', confidence_score: 90, risk_score: 70,
    message: 'test', status: 'new', created_at: '2026-11-28T10:00:00Z', acknowledged_at: null,
    event_timeline: [],
  };
}

describe('AlertDetailDrawerComponent IP pivot', () => {
  let navigate: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    navigate = vi.fn(() => Promise.resolve(true));
    TestBed.configureTestingModule({
      imports: [AlertDetailDrawerComponent],
      providers: [
        { provide: Router, useValue: { navigate } },
        { provide: ThreatStoreService, useValue: { createCaseFromAlert: () => EMPTY } },
      ],
    });
  });

  const render = (ip: string | null) => {
    const fixture = TestBed.createComponent(AlertDetailDrawerComponent);
    fixture.componentRef.setInput('alert', makeAlert(ip));
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  };

  const button = (el: HTMLElement, text: string) =>
    [...el.querySelectorAll<HTMLButtonElement>('.action-bar button')].find(b => b.textContent!.includes(text));

  it('opens the source IP in Threat Intelligence', () => {
    const el = render(IP);
    button(el, 'Investigate IP')!.click();
    expect(navigate).toHaveBeenCalledWith(['/threats'], { queryParams: { ip: IP } });
  });

  it('opens a hunt for the source IP', () => {
    const el = render(IP);
    button(el, 'Hunt IP')!.click();
    expect(navigate).toHaveBeenCalledWith(['/hunting'], { queryParams: { ip: IP } });
  });

  it('shows no IP actions for an alert without an IP', () => {
    const el = render(null);
    expect(button(el, 'Investigate IP')).toBeUndefined();
    expect(button(el, 'Hunt IP')).toBeUndefined();
    expect(button(el, 'Create Case')).toBeDefined();
  });
});
