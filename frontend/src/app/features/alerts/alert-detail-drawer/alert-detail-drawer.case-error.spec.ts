import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { throwError } from 'rxjs';

import { AlertDetailDrawerComponent } from './alert-detail-drawer.component';
import { ThreatStoreService } from '../../../core/services/threat-store.service';
import { ThreatAlert } from '../../../shared/models/threat.models';

const ALERT: ThreatAlert = {
  id: 'ALT-0002', source: 'rule', detection_source: 'sigma_rule',
  type: 'SQLi', severity: 'critical', ip: '203.0.113.34',
  country: 'Germany', country_code: 'DE', affected_asset: 'Database Server',
  mitre_technique: 'T1190', confidence_score: 90, risk_score: 70,
  message: 'test', status: 'new', created_at: '2026-11-28T10:00:00Z', acknowledged_at: null,
  event_timeline: [],
};

/** A failed Create Case is handed to the page (caseFailed) instead of being
 *  dropped, and the page's message shows in the drawer (caseError). */
describe('AlertDetailDrawerComponent Create Case failure', () => {
  const error = new HttpErrorResponse({ status: 409, error: { detail: 'This alert is closed' } });

  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [AlertDetailDrawerComponent],
      providers: [
        { provide: Router, useValue: { navigate: vi.fn(() => Promise.resolve(true)) } },
        { provide: ThreatStoreService, useValue: { createCaseFromAlert: () => throwError(() => error) } },
      ],
    });
  });

  const render = () => {
    const fixture = TestBed.createComponent(AlertDetailDrawerComponent);
    fixture.componentRef.setInput('alert', ALERT);
    fixture.detectChanges();
    return fixture;
  };

  it('emits the error and resets the button', () => {
    const fixture = render();
    const failed: unknown[] = [];
    fixture.componentInstance.caseFailed.subscribe(e => failed.push(e));
    const el = fixture.nativeElement as HTMLElement;
    el.querySelector<HTMLButtonElement>('.action-btn.case')!.click();
    fixture.detectChanges();
    expect(failed).toEqual([error]);
    expect(fixture.componentInstance.caseId()).toBeNull();
    const btn = el.querySelector<HTMLButtonElement>('.action-btn.case')!;
    expect(btn.disabled).toBe(false);
    expect(btn.textContent).toContain('Create Case');
  });

  it('shows the message it is given as an alert, and nothing without one', () => {
    const fixture = render();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('.case-error')).toBeNull();
    fixture.componentRef.setInput('caseError', 'This alert is closed');
    fixture.detectChanges();
    const msg = el.querySelector('.case-error')!;
    expect(msg.textContent!.trim()).toBe('This alert is closed');
    expect(msg.getAttribute('role')).toBe('alert');
  });
});
