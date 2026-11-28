import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { of } from 'rxjs';

import { ThreatDetailDrawerComponent } from './threat-detail-drawer.component';
import { ThreatStoreService } from '../../../core/services/threat-store.service';
import { IpHistory } from '../../../shared/models/threat.models';

const IP = '203.0.113.34';

// GET /api/ip/{ip}/history sends events newest first.
const HISTORY: IpHistory = {
  ip: IP, score: 70, threat_level: 'high', regions: ['EU'], mitre_tags: [],
  events: [
    { ip: IP, score: 82, threat_level: 'critical', attack_type: 'SQLi', timestamp: '2026-11-28T10:05:00Z',
      region: 'EU', payload: "' OR 1=1--", target_endpoint: '/api/login' },
    { ip: IP, score: 58, threat_level: 'medium', attack_type: 'DDoS', timestamp: '2026-11-28T10:00:00Z',
      region: 'EU', packet_rate: 12000, duration_sec: 30, protocol: 'UDP' },
  ],
};

describe('ThreatDetailDrawerComponent attack details', () => {
  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [ThreatDetailDrawerComponent],
      providers: [
        { provide: Router, useValue: { navigate: () => Promise.resolve(true) } },
        { provide: ThreatStoreService, useValue: {
          fetchIpHistory: () => of(HISTORY),
          fetchAiSummary: () => of({ summary: null }),
          fetchIpGeo: () => of(null),
          fetchRelatedIps: () => of({ related: [] }),
          getBlockStatus: () => of({ blocked: false }),
          getIpCase: () => of({ case_id: null }),
        } },
      ],
    });
  });

  it('shows the newest event, the first one the server sends', () => {
    const fixture = TestBed.createComponent(ThreatDetailDrawerComponent);
    fixture.componentRef.setInput('ip', IP);
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;

    const titles = [...el.querySelectorAll('.section-title')].map(t => t.textContent!.trim());
    expect(titles).toContain('ATTACK DETAILS — SQLi');
    expect(titles).not.toContain('ATTACK DETAILS — DDoS');
    expect(el.querySelector('.payload-val')?.textContent).toContain("' OR 1=1--");
  });
});
