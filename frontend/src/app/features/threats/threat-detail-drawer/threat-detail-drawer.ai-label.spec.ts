import { TestBed } from '@angular/core/testing';
import { HttpErrorResponse } from '@angular/common/http';
import { Router } from '@angular/router';
import { Observable, of, throwError } from 'rxjs';

import { ThreatDetailDrawerComponent } from './threat-detail-drawer.component';
import { ThreatStoreService } from '../../../core/services/threat-store.service';

/** An AI summary is labelled as AI-generated and possibly wrong, and says
 *  which facts it was written from, in text tied to the summary. */
describe('ThreatDetailDrawerComponent AI summary label', () => {
  let summaryReply: () => Observable<{ summary: string | null }>;

  beforeEach(() => {
    summaryReply = () => of({ summary: 'A summary.' });
    TestBed.configureTestingModule({
      imports: [ThreatDetailDrawerComponent],
      providers: [
        { provide: Router, useValue: { navigate: () => Promise.resolve(true) } },
        { provide: ThreatStoreService, useValue: {
          fetchIpHistory: (ip: string) => of({ ip, score: 0, threat_level: 'low', events: [], regions: [], mitre_tags: [] }),
          fetchAiSummary: () => summaryReply(),
          fetchIpGeo: () => of(null),
          fetchRelatedIps: () => of({ related: [] }),
          getBlockStatus: () => of({ blocked: false }),
          getIpCase: () => of({ case_id: null }),
        } },
      ],
    });
  });

  const open = () => {
    const fixture = TestBed.createComponent(ThreatDetailDrawerComponent);
    fixture.componentRef.setInput('ip', '203.0.113.34');
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  };

  it('shows the label under the summary and links it to the summary', () => {
    const el = open();
    const note = el.querySelector('.ai-note')!;
    expect(note.textContent).toContain('AI-generated, may be wrong.');
    expect(note.textContent).toContain("this address's recorded events only");
    expect(el.querySelector('.ai-summary')!.getAttribute('aria-describedby')).toBe(note.id);
  });

  it('shows no label without a summary (limit reached)', () => {
    summaryReply = () => throwError(() => new HttpErrorResponse({ status: 429 }));
    const el = open();
    expect(el.querySelector('.ai-limited')).not.toBeNull();
    expect(el.querySelector('.ai-note')).toBeNull();
  });
});
