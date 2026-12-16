import { TestBed } from '@angular/core/testing';
import { signal } from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';

import { Incidents } from './incidents';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { AuthService } from '../../core/services/auth';
import { CurrentUser } from '../../core/auth/permissions';
import { Incident } from '../../shared/models/threat.models';

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };

const kase = (id: string, title: string, assigned_to: string | null): Incident => ({
  id, title, assigned_to, severity: 'high', status: 'open', attack_type: 'SQLi', source_region: 'US', event_count: 1,
  created_at: '2026-12-01T10:00:00Z', updated_at: '2026-12-01T10:00:00Z', mitre_tags: [], notes: [], completed_tasks: [],
});
const MINE = kase('INC-1', 'Mine', 'alice');
const BOBS = kase('INC-2', 'Bob', 'bob');
const FREE = kase('INC-3', 'Free', null);

/** The case list's All / Mine toggle, "(you)" on the user's cases, and a
 *  case that is gone when it is taken. */
describe('Incidents: assignment in the list', () => {
  const store = {
    fetchIncidents: vi.fn(() => of([MINE, BOBS, FREE])),
    getUsers: vi.fn(() => of([])),
    getUserDirectory: vi.fn(() => of([])),
    patchIncident: vi.fn(),
  };

  function open() {
    TestBed.configureTestingModule({
      imports: [Incidents],
      providers: [
        provideRouter([]),
        { provide: ThreatStoreService, useValue: store },
        { provide: AuthService, useValue: { currentUser: signal(ALICE) } },
      ],
    });
    const fixture = TestBed.createComponent(Incidents);
    fixture.detectChanges();
    return fixture;
  }

  const ids = (f: ReturnType<typeof open>) =>
    [...f.nativeElement.querySelectorAll('.inc-row .id-cell')].map(c => (c as HTMLElement).textContent!.trim());
  const viewBtn = (f: ReturnType<typeof open>, label: string) =>
    [...f.nativeElement.querySelectorAll('.view-btn')].find(b => (b as HTMLElement).textContent!.trim().startsWith(label)) as HTMLButtonElement;

  beforeEach(() => vi.clearAllMocks());

  it('starts on All with counts, and Mine shows only the user\'s cases', () => {
    const f = open();
    expect(viewBtn(f, 'All').getAttribute('aria-pressed')).toBe('true');
    expect(viewBtn(f, 'All').textContent!.replace(/\s+/g, ' ').trim()).toBe('All 3');
    expect(viewBtn(f, 'Mine').textContent!.replace(/\s+/g, ' ').trim()).toBe('Mine 1');
    expect(ids(f)).toEqual(['INC-1', 'INC-2', 'INC-3']);

    viewBtn(f, 'Mine').click();
    f.detectChanges();

    expect(viewBtn(f, 'Mine').getAttribute('aria-pressed')).toBe('true');
    expect(viewBtn(f, 'All').getAttribute('aria-pressed')).toBe('false');
    expect(ids(f)).toEqual(['INC-1']);
  });

  it('Mine with no cases of the user says so', () => {
    store.fetchIncidents.mockReturnValueOnce(of([BOBS]));
    const f = open();
    viewBtn(f, 'Mine').click();
    f.detectChanges();
    expect(f.nativeElement.querySelector('.empty').textContent.trim())
      .toBe('No cases assigned to you. Choose All to see every case.');
  });

  it('marks the user\'s cases "(you)" and names unassigned cases for screen readers', () => {
    const f = open();
    const cells = [...f.nativeElement.querySelectorAll('.assignee-cell')].map(c => (c as HTMLElement).textContent!.replace(/\s+/g, ' ').trim());
    expect(cells).toEqual(['alice (you)', 'bob', '—Unassigned']);
  });

  it('a Take on a case that is gone (404): says so, reloads and closes the drawer', () => {
    const f = open();
    (f.nativeElement.querySelectorAll('.inc-row')[2] as HTMLElement).click();
    f.detectChanges();
    store.patchIncident.mockReturnValue(throwError(() => new HttpErrorResponse({ status: 404 })));
    store.fetchIncidents.mockReturnValueOnce(of([MINE, BOBS]));

    (f.nativeElement.querySelector('.take-btn') as HTMLButtonElement).click();
    f.detectChanges();

    expect(f.nativeElement.querySelector('.toast').textContent.trim())
      .toBe('This case is no longer available; the list was reloaded');
    expect(f.componentInstance.selected()).toBeNull();
    expect(ids(f)).toEqual(['INC-1', 'INC-2']);
  });

  it('a refused Take (409) reloads the list so the drawer shows the new assignee', () => {
    const f = open();
    (f.nativeElement.querySelectorAll('.inc-row')[2] as HTMLElement).click();
    f.detectChanges();
    store.patchIncident.mockReturnValue(throwError(() => new HttpErrorResponse({
      status: 409, error: { detail: "This case's assignee changed since you loaded it" },
    })));
    store.fetchIncidents.mockReturnValueOnce(of([MINE, BOBS, { ...FREE, assigned_to: 'bob' }]));
    vi.spyOn(console, 'error').mockImplementation(() => undefined);

    (f.nativeElement.querySelector('.take-btn') as HTMLButtonElement).click();
    f.detectChanges();

    expect(f.nativeElement.querySelector('.toast').textContent.trim())
      .toBe("Could not update INC-3: This case's assignee changed since you loaded it");
    expect(f.componentInstance.selected()?.assigned_to).toBe('bob');
    expect(f.nativeElement.querySelector('.take-btn')).toBeNull();
  });
});
