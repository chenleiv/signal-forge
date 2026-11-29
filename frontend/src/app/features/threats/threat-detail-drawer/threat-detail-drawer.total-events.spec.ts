import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { of } from 'rxjs';

import { ThreatDetailDrawerComponent } from './threat-detail-drawer.component';
import { ThreatStoreService } from '../../../core/services/threat-store.service';
import { IpHistory, ThreatEvent } from '../../../shared/models/threat.models';

const IP = '203.0.113.34';

const event = (n: number): ThreatEvent => ({
  ip: IP, score: 60, threat_level: 'high', attack_type: 'PortScan',
  timestamp: new Date(Date.UTC(2026, 10, 28, 10, 0, n)).toISOString(), region: 'EU',
});

describe('ThreatDetailDrawerComponent event count', () => {
  const eventsShown = (history: IpHistory) => {
    TestBed.configureTestingModule({
      imports: [ThreatDetailDrawerComponent],
      providers: [
        { provide: Router, useValue: { navigate: () => Promise.resolve(true) } },
        { provide: ThreatStoreService, useValue: {
          fetchIpHistory: () => of(history),
          fetchAiSummary: () => of({ summary: null }),
          fetchIpGeo: () => of(null),
          fetchRelatedIps: () => of({ related: [] }),
          getBlockStatus: () => of({ blocked: false }),
          getIpCase: () => of({ case_id: null }),
        } },
      ],
    });
    const fixture = TestBed.createComponent(ThreatDetailDrawerComponent);
    fixture.componentRef.setInput('ip', IP);
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    const row = [...el.querySelectorAll('.meta-row')].find(r => r.querySelector('.meta-label')?.textContent?.trim() === 'Events')!;
    return row.querySelector('.meta-val')!.textContent!.trim();
  };

  const base = { ip: IP, score: 60, threat_level: 'high' as const, regions: ['EU'], mitre_tags: [] };
  const fifty = Array.from({ length: 50 }, (_, n) => event(n));

  it('shows every stored event, not only the 50 the server lists', () => {
    expect(eventsShown({ ...base, events: fifty, total_events: 173 })).toBe('173');
  });

  it('falls back to the listed events when the total is missing', () => {
    expect(eventsShown({ ...base, events: fifty.slice(0, 3) })).toBe('3');
  });
});
