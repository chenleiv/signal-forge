import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { of } from 'rxjs';

import { ThreatDetailDrawerComponent } from './threat-detail-drawer.component';
import { ThreatStoreService } from '../../../core/services/threat-store.service';

const IP = '203.0.113.34';

/** /related matches IPs only by a shared attack type, so the heading says that. */
describe('ThreatDetailDrawerComponent shared attack types', () => {
  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [ThreatDetailDrawerComponent],
      providers: [
        { provide: Router, useValue: { navigate: () => Promise.resolve(true) } },
        { provide: ThreatStoreService, useValue: {
          fetchIpHistory: () => of({ ip: IP, score: 0, threat_level: 'low', events: [], regions: [], mitre_tags: [] }),
          fetchAiSummary: () => of({ summary: null }),
          fetchIpGeo: () => of(null),
          fetchRelatedIps: () => of({ related: [
            { ip: '198.51.100.12', shared_attacks: ['SQLi'], score: 70, threat_level: 'high', event_count: 4 },
          ] }),
          getBlockStatus: () => of({ blocked: false }),
          getIpCase: () => of({ case_id: null }),
        } },
      ],
    });
  });

  it('names the section after what it matches on', () => {
    const fixture = TestBed.createComponent(ThreatDetailDrawerComponent);
    fixture.componentRef.setInput('ip', IP);
    fixture.detectChanges();
    const titles = [...(fixture.nativeElement as HTMLElement).querySelectorAll('.section-title')]
      .map(t => t.textContent!.trim());
    expect(titles).toContain('SHARED ATTACK TYPES (1)');
    expect(titles.some(t => t.startsWith('RELATED THREATS'))).toBe(false);
  });
});
