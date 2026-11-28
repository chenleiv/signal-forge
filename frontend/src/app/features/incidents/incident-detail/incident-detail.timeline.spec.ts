import { TestBed } from '@angular/core/testing';
import { signal } from '@angular/core';
import { provideRouter } from '@angular/router';
import { of } from 'rxjs';
import { IncidentDetailComponent } from './incident-detail.component';
import { ThreatStoreService } from '../../../core/services/threat-store.service';
import { AuthService } from '../../../core/services/auth';
import { CurrentUser } from '../../../core/auth/permissions';
import { Incident, IncidentNote } from '../../../shared/models/threat.models';

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };
const CREATED = '2026-11-28T10:00:00Z';

function incident(overrides: Partial<Incident> = {}): Incident {
  return {
    id: 'INC-1', title: 't', severity: 'high', status: 'investigating', attack_type: 'SQLi',
    source_region: 'US', event_count: 1, assigned_to: 'alice', created_at: CREATED, updated_at: CREATED,
    mitre_tags: [], notes: [], completed_tasks: [],
    ...overrides,
  };
}

/** The timeline is built from stored data only, so it survives a reload. */
describe('IncidentDetailComponent timeline', () => {
  const newNote: IncidentNote = { author: 'alice', text: 'new', at: '2026-11-28T10:30:00Z' };
  const store = {
    getUsers: vi.fn(() => of([])),
    getUserDirectory: vi.fn(() => of([
      { username: 'alice', display_name: 'Alice Chen', deleted: false },
      { username: 'bob', display_name: 'Bob Stone', deleted: true },
    ])),
    patchIncident: vi.fn(),
    updateIncidentTasks: vi.fn(),
    addIncidentNote: vi.fn(() => of(newNote)),
  };

  function create(inc: Incident) {
    TestBed.configureTestingModule({
      imports: [IncidentDetailComponent],
      providers: [
        provideRouter([]),
        { provide: ThreatStoreService, useValue: store },
        { provide: AuthService, useValue: { currentUser: signal(ALICE) } },
      ],
    });
    const fixture = TestBed.createComponent(IncidentDetailComponent);
    fixture.componentRef.setInput('incident', inc);
    fixture.detectChanges();
    return fixture;
  }

  const labels = (el: HTMLElement) =>
    [...el.querySelectorAll('.tl-label')].map(l => l.textContent!.trim());

  beforeEach(() => vi.clearAllMocks());

  it('lists creation, every saved note and the last update, newest first', () => {
    const fixture = create(incident({
      updated_at: '2026-11-28T10:20:00Z',
      notes: [
        { author: 'alice', text: 'a', at: '2026-11-28T10:05:00Z' },
        { author: 'bob', text: 'b', at: '2026-11-28T10:10:00Z' },
      ],
    }));
    expect(labels(fixture.nativeElement)).toEqual([
      'Last updated',
      'Note by Bob Stone (deleted)',
      'Note by Alice Chen',
      'Incident created',
    ]);
  });

  it('shows no "Last updated" entry for an incident never changed', () => {
    const fixture = create(incident());
    expect(labels(fixture.nativeElement)).toEqual(['Incident created']);
  });

  it('adds an entry for a newly added note', () => {
    const fixture = create(incident());
    fixture.componentInstance.newNote.set('new');
    fixture.componentInstance.addNote();
    fixture.detectChanges();
    expect(labels(fixture.nativeElement)).toEqual(['Note by Alice Chen', 'Incident created']);
  });

  it('keeps the note entries when the parent passes in a refreshed incident', () => {
    const notes = [{ author: 'alice', text: 'a', at: '2026-11-28T10:05:00Z' }];
    const fixture = create(incident({ notes }));
    fixture.componentRef.setInput('incident', incident({ notes, updated_at: '2026-11-28T10:40:00Z' }));
    fixture.detectChanges();
    expect(labels(fixture.nativeElement)).toEqual(['Last updated', 'Note by Alice Chen', 'Incident created']);
  });
});
