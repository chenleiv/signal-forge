import { TestBed } from '@angular/core/testing';
import { signal } from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { Subject, of, throwError } from 'rxjs';
import { IncidentDetailComponent } from './incident-detail.component';
import { ThreatStoreService } from '../../../core/services/threat-store.service';
import { AuthService } from '../../../core/services/auth';
import { CurrentUser } from '../../../core/auth/permissions';
import { Incident, IncidentStatus } from '../../../shared/models/threat.models';

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };
const MIRA: CurrentUser = { username: 'mira', display_name: 'Mira Patel', role: 'manager' };
const DIRECTORY = [
  { username: 'alice', display_name: 'Alice Chen', deleted: false },
  { username: 'bob', display_name: 'Bob Martinez', deleted: false },
  { username: 'mira', display_name: 'Mira Patel', deleted: false },
];
const USERS = DIRECTORY.map(u => ({ username: u.username, display_name: u.display_name, role: 'analyst' }));

function incident(assigned_to: string | null, status: IncidentStatus = 'open'): Incident {
  return {
    id: 'INC-1', title: 't', severity: 'high', status, attack_type: 'SQLi',
    source_region: 'US', event_count: 1, assigned_to, created_at: '2026-09-26T10:00:00Z', updated_at: '2026-09-26T10:00:00Z',
    mitre_tags: [], notes: [], completed_tasks: [],
  } as Incident;
}

/** The drawer's Assignment section: Take, Take over, Release and Assign,
 *  the assignee shown with each change, focus, and refusals. */
describe('IncidentDetailComponent: assignment', () => {
  const store = {
    getUsers: vi.fn(() => of(USERS)),
    getUserDirectory: vi.fn(() => of(DIRECTORY)),
    patchIncident: vi.fn(),
    updateIncidentTasks: vi.fn(),
    addIncidentNote: vi.fn(),
  };

  function create(user: CurrentUser, inc: Incident) {
    TestBed.configureTestingModule({
      imports: [IncidentDetailComponent],
      providers: [
        provideRouter([]),
        { provide: ThreatStoreService, useValue: store },
        { provide: AuthService, useValue: { currentUser: signal(user) } },
      ],
    });
    const fixture = TestBed.createComponent(IncidentDetailComponent);
    document.body.appendChild(fixture.nativeElement);   // focus needs a connected element
    fixture.componentRef.setInput('incident', inc);
    // As the page does: show the updated case.
    fixture.componentInstance.incidentChange.subscribe(u => fixture.componentRef.setInput('incident', u));
    fixture.detectChanges();
    return fixture;
  }

  const q = (f: ReturnType<typeof create>, sel: string) => f.nativeElement.querySelector(sel) as HTMLElement | null;
  const text = (f: ReturnType<typeof create>) => (q(f, '.assignment')?.textContent ?? '').replace(/\s+/g, ' ').trim();

  let logged: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    vi.clearAllMocks();
    logged = vi.spyOn(console, 'error').mockImplementation(() => undefined);
  });
  afterEach(() => {
    logged.mockRestore();
    document.body.innerHTML = '';
  });

  it('an analyst on an unassigned case: Take with a hint; Take sends the assignee shown and focuses Release', async () => {
    store.patchIncident.mockImplementation((_id: string, p: Partial<Incident>) => of(incident(p.assigned_to ?? null)));
    const f = create(ALICE, incident(null));
    expect(text(f)).toContain('Unassigned');
    expect(text(f)).toContain('Take this case to change its status, tasks or notes.');
    const take = q(f, '.take-btn')!;
    expect(take.getAttribute('aria-label')).toBe('Take case INC-1');
    expect(q(f, '.release-btn')).toBeNull();
    expect(q(f, '.assignee-select')).toBeNull();

    take.click();
    f.detectChanges();
    await f.whenStable();

    expect(store.patchIncident).toHaveBeenCalledWith('INC-1', { assigned_to: 'alice', expected_assignee: null });
    expect(text(f)).toContain('Alice Chen (you)');
    expect(document.activeElement).toBe(q(f, '.release-btn'));
  });

  it('the analyst assignee: Release sends null with the assignee shown and focuses Take', async () => {
    store.patchIncident.mockImplementation((_id: string, p: Partial<Incident>) => of(incident(p.assigned_to ?? null)));
    const f = create(ALICE, incident('alice'));
    expect(q(f, '.take-btn')).toBeNull();
    expect(q(f, '.assignment-hint')).toBeNull();

    q(f, '.release-btn')!.click();
    f.detectChanges();
    await f.whenStable();

    expect(store.patchIncident).toHaveBeenCalledWith('INC-1', { assigned_to: null, expected_assignee: 'alice' });
    expect(document.activeElement).toBe(q(f, '.take-btn'));
  });

  it('an analyst on a closed case: no Take and no Release', () => {
    expect(q(create(ALICE, incident('alice', 'closed')), '.release-btn')).toBeNull();
    TestBed.resetTestingModule();
    const f = create(ALICE, incident(null, 'closed'));
    expect(q(f, '.take-btn')).toBeNull();
    expect(text(f)).toContain('Only a manager or an admin can change this closed case.');
  });

  it('an analyst on someone else\'s case: no actions, and who can change it', () => {
    const f = create(ALICE, incident('bob'));
    expect(f.nativeElement.querySelectorAll('.assign-btn').length).toBe(0);
    expect(text(f)).toContain('Only Bob Martinez, a manager or an admin can change this case.');
  });

  it('a manager on someone else\'s case: Take over, Release and the Assign select', () => {
    const f = create(MIRA, incident('bob'));
    expect(q(f, '.take-over-btn')!.getAttribute('aria-label')).toBe('Take over case INC-1 from Bob Martinez');
    expect(q(f, '.release-btn')).not.toBeNull();
    expect(q(f, '.take-btn')).toBeNull();
    const label = q(f, '.assign-label') as HTMLLabelElement;
    expect(label.htmlFor).toBe((q(f, '.assignee-select') as HTMLSelectElement).id);
  });

  it('Take over sends the manager with the assignee shown', () => {
    store.patchIncident.mockReturnValue(of(incident('mira')));
    const f = create(MIRA, incident('bob'));
    q(f, '.take-over-btn')!.click();
    expect(store.patchIncident).toHaveBeenCalledWith('INC-1', { assigned_to: 'mira', expected_assignee: 'bob' });
  });

  it('Assign does nothing until a different person is chosen, then sends the choice', () => {
    store.patchIncident.mockReturnValue(of(incident('alice')));
    const f = create(MIRA, incident('bob'));
    const assign = q(f, '.assign-confirm')!;
    expect(assign.getAttribute('aria-disabled')).toBe('true');
    assign.click();
    expect(store.patchIncident).not.toHaveBeenCalled();

    const select = q(f, '.assignee-select') as HTMLSelectElement;
    select.value = 'alice';
    select.dispatchEvent(new Event('change'));
    f.detectChanges();
    expect(assign.getAttribute('aria-disabled')).toBeNull();
    assign.click();

    expect(store.patchIncident).toHaveBeenCalledOnce();
    expect(store.patchIncident).toHaveBeenCalledWith('INC-1', { assigned_to: 'alice', expected_assignee: 'bob' });
  });

  it('a second click while a change is on its way sends nothing', () => {
    const reply = new Subject<Incident>();
    store.patchIncident.mockReturnValue(reply);
    const f = create(ALICE, incident(null));
    const take = q(f, '.take-btn')!;
    take.click();
    f.detectChanges();
    expect(take.getAttribute('aria-disabled')).toBe('true');
    take.click();
    expect(store.patchIncident).toHaveBeenCalledOnce();
  });

  it.each([403, 409])('a refused change (%s): the server reason, a reload, focus on the section', async status => {
    store.patchIncident.mockReturnValue(throwError(() => new HttpErrorResponse({
      status, error: { detail: "This case's assignee changed since you loaded it" },
    })));
    const f = create(ALICE, incident(null));
    const failed = vi.fn(), conflict = vi.fn();
    f.componentInstance.updateFailed.subscribe(failed);
    f.componentInstance.conflict.subscribe(conflict);

    q(f, '.take-btn')!.click();
    f.detectChanges();
    await f.whenStable();

    expect(failed).toHaveBeenCalledWith("Could not update INC-1: This case's assignee changed since you loaded it");
    expect(conflict).toHaveBeenCalledOnce();
    expect(document.activeElement).toBe(q(f, '.assignment-title'));
  });

  it('a gone case (404) is reported as gone, without a second message', () => {
    store.patchIncident.mockReturnValue(throwError(() => new HttpErrorResponse({ status: 404 })));
    const f = create(ALICE, incident(null));
    const failed = vi.fn(), gone = vi.fn();
    f.componentInstance.updateFailed.subscribe(failed);
    f.componentInstance.gone.subscribe(gone);
    q(f, '.take-btn')!.click();
    expect(gone).toHaveBeenCalledWith('INC-1');
    expect(failed).not.toHaveBeenCalled();
  });

  it('a rate-limited change (429) asks to wait', () => {
    store.patchIncident.mockReturnValue(throwError(() => new HttpErrorResponse({ status: 429 })));
    const f = create(ALICE, incident(null));
    const failed = vi.fn(), conflict = vi.fn();
    f.componentInstance.updateFailed.subscribe(failed);
    f.componentInstance.conflict.subscribe(conflict);
    q(f, '.take-btn')!.click();
    expect(failed).toHaveBeenCalledWith('Too many requests. Wait a moment, then try again.');
    expect(conflict).not.toHaveBeenCalled();
    expect(q(f, '.take-btn')!.getAttribute('aria-disabled')).toBeNull();   // ready to retry
  });
});
