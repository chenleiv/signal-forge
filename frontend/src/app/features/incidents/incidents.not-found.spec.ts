import { TestBed } from '@angular/core/testing';
import { signal } from '@angular/core';
import { ActivatedRoute, convertToParamMap, provideRouter } from '@angular/router';
import { of } from 'rxjs';

import { Incidents } from './incidents';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { AuthService } from '../../core/services/auth';
import { DemoModeService } from '../../core/services/demo-mode.service';
import { Incident } from '../../shared/models/threat.models';

const INCIDENT: Incident = {
  id: 'INC-1001', title: 'Brute Force authentication attack', severity: 'high', status: 'open',
  attack_type: 'BruteForce', source_ip: '203.0.113.34', source_region: 'EU', event_count: 7,
  assigned_to: null, created_at: '2026-11-28T10:00:00Z', updated_at: '2026-11-28T10:00:00Z',
  mitre_tags: [], notes: [], completed_tasks: [],
};

describe('Incidents: a link to an incident that does not exist', () => {
  function open(id: string | null, demo = false) {
    TestBed.configureTestingModule({
      imports: [Incidents],
      providers: [
        provideRouter([]),
        { provide: ActivatedRoute, useValue: { snapshot: { queryParamMap: convertToParamMap(id ? { id } : {}) } } },
        { provide: ThreatStoreService, useValue: {
          fetchIncidents: () => of([INCIDENT]), getUsers: () => of([]), getUserDirectory: () => of([]),
        } },
        { provide: AuthService, useValue: { currentUser: signal(null) } },
        { provide: DemoModeService, useValue: { enabled: signal(demo) } },
      ],
    });
    const fixture = TestBed.createComponent(Incidents);
    fixture.detectChanges();
    return fixture;
  }

  const banner = (el: HTMLElement) => el.querySelector<HTMLElement>('.not-found');

  it('says the incident was not found', () => {
    const el = open('INC-DEMO-1').nativeElement as HTMLElement;
    expect(banner(el)!.getAttribute('role')).toBe('alert');
    expect(banner(el)!.textContent!.replace(/\s+/g, ' ').trim()).toContain('Incident INC-DEMO-1 not found.');
    expect(banner(el)!.textContent).not.toContain('Demo cases');
  });

  it('explains in demo mode that browser-only cases are cleared on reload', () => {
    const el = open('INC-DEMO-1', true).nativeElement as HTMLElement;
    expect(banner(el)!.textContent).toContain('Demo cases exist only in your browser and are cleared on reload.');
  });

  it('opens a known incident without the message', () => {
    const fixture = open('INC-1001');
    expect(banner(fixture.nativeElement)).toBeNull();
    expect(fixture.componentInstance.selected()?.id).toBe('INC-1001');
  });

  it('shows nothing without an id', () => {
    expect(banner(open(null).nativeElement)).toBeNull();
  });

  it('can be dismissed, and goes away when another incident is opened', () => {
    const fixture = open('INC-DEMO-1');
    const el = fixture.nativeElement as HTMLElement;
    el.querySelector<HTMLButtonElement>('.not-found-close')!.click();
    fixture.detectChanges();
    expect(banner(el)).toBeNull();

    fixture.componentInstance.notFoundId.set('INC-DEMO-1');
    fixture.componentInstance.open(INCIDENT);
    fixture.detectChanges();
    expect(banner(el)).toBeNull();
  });
});
