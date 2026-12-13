import { TestBed } from '@angular/core/testing';
import { signal } from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { Observable, of, throwError } from 'rxjs';
import { Incidents } from './incidents';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { AuthService } from '../../core/services/auth';
import { CurrentUser } from '../../core/auth/permissions';
import { Incident } from '../../shared/models/threat.models';

/** Closing a case asks for a verdict in the shared Close dialog, and a
 *  failure is handled like the alerts' Close (backend: routers/incidents). */

const MANAGER: CurrentUser = { username: 'mia', display_name: 'Mia Manager', role: 'manager' };
const ANALYST: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };

const INCIDENT: Incident = {
  id: 'INC-7', title: 'Brute force on the VPN', severity: 'high', status: 'investigating', attack_type: 'BruteForce',
  source_region: 'US', event_count: 3, assigned_to: 'alice',
  created_at: '2026-11-18T10:00:00Z', updated_at: '2026-11-18T10:00:00Z',
  mitre_tags: [], notes: [], completed_tasks: [],
};

const CLOSED: Incident = {
  ...INCIDENT, status: 'closed', verdict: 'false_positive', summary: 'Known scanner',
  closed_by: 'alice', closed_at: '2026-11-18T11:00:00Z',
};

const fail = (status: number, detail?: unknown) =>
  throwError(() => new HttpErrorResponse({ status, error: detail === undefined ? null : { detail } }));

describe('Incidents: close a case with a verdict', () => {
  let list: Incident[];
  const store = {
    fetchIncidents: vi.fn(() => of(list)),
    getUsers: vi.fn(() => of([{ username: 'alice', display_name: 'Alice Chen', role: 'analyst' }])),
    getUserDirectory: vi.fn(() => of([{ username: 'alice', display_name: 'Alice Chen', deleted: false }])),
    patchIncident: vi.fn(),
    closeIncident: vi.fn<(...args: unknown[]) => Observable<Incident>>(),
  };

  let mounted: HTMLElement | null = null;

  function open(user: CurrentUser = MANAGER) {
    TestBed.configureTestingModule({
      imports: [Incidents],
      providers: [
        provideRouter([]),
        { provide: ThreatStoreService, useValue: store },
        { provide: AuthService, useValue: { currentUser: signal(user) } },
      ],
    });
    const fixture = TestBed.createComponent(Incidents);
    mounted = fixture.nativeElement as HTMLElement;
    document.body.appendChild(mounted);
    fixture.detectChanges();
    (fixture.nativeElement.querySelector('.inc-row') as HTMLElement).click();
    fixture.detectChanges();
    return fixture;
  }

  type F = ReturnType<typeof open>;
  const el = (f: F) => f.nativeElement as HTMLElement;
  const closedBtn = (f: F) => [...el(f).querySelectorAll<HTMLButtonElement>('.status-btn')]
    .find(b => b.textContent?.trim() === 'closed')!;
  const dialog = (f: F) => el(f).querySelector<HTMLElement>('[role="dialog"]');
  const toast = (f: F) => el(f).querySelector('.toast')?.textContent?.trim();
  const settle = async (f: F) => { f.detectChanges(); await f.whenStable(); f.detectChanges(); };

  async function closeWith(f: F, verdictIndex = 1, summary = 'Known scanner') {
    closedBtn(f).click();
    await settle(f);
    el(f).querySelectorAll<HTMLInputElement>('input[type="radio"]')[verdictIndex].click();
    const ta = el(f).querySelector<HTMLTextAreaElement>('textarea')!;
    ta.value = summary;
    ta.dispatchEvent(new Event('input'));
    f.detectChanges();
    el(f).querySelector<HTMLButtonElement>('.dlg-confirm')!.click();
    await settle(f);
  }

  beforeEach(() => {
    vi.clearAllMocks();
    list = [{ ...INCIDENT }];
  });
  afterEach(() => {
    mounted?.remove();
    mounted = null;
  });

  it('the closed status button opens the dialog instead of patching', async () => {
    const f = open();
    expect(closedBtn(f).getAttribute('aria-haspopup')).toBe('dialog');
    closedBtn(f).click();
    await settle(f);
    expect(store.patchIncident).not.toHaveBeenCalled();
    const d = dialog(f)!;
    expect(d.getAttribute('aria-modal')).toBe('true');
    expect(el(f).querySelector(`#${d.getAttribute('aria-labelledby')}`)!.textContent!.trim()).toBe('Close case');
    expect(el(f).querySelector(`#${d.getAttribute('aria-describedby')}`)!.textContent).toContain('INC-7 · Brute force on the VPN');
    expect(el(f).querySelector('.dlg-confirm')!.textContent!.trim()).toBe('Close case');
    // Outside the drawer: its transform would trap the fixed backdrop.
    expect(el(f).querySelector('.drawer-overlay [role="dialog"]')).toBeNull();
  });

  it('sends the verdict, summary and status shown, then shows the resolution and returns focus', async () => {
    store.closeIncident.mockReturnValue(of(CLOSED));
    const f = open();
    await closeWith(f);
    expect(store.closeIncident).toHaveBeenCalledWith('INC-7', 'false_positive', 'Known scanner', 'investigating');
    expect(dialog(f)).toBeNull();
    expect(f.componentInstance.selected()?.status).toBe('closed');
    expect(el(f).querySelector('.resolution .verdict-badge')!.textContent!.trim()).toBe('False positive');
    expect(el(f).querySelector('.resolution-summary')!.textContent!.trim()).toBe('Known scanner');
    expect(el(f).querySelector('.row-verdict')!.textContent!.trim()).toBe('False positive');
    expect(document.activeElement).toBe(closedBtn(f));
  });

  it('a verdict is required before anything is sent', async () => {
    const f = open();
    closedBtn(f).click();
    await settle(f);
    el(f).querySelector<HTMLButtonElement>('.dlg-confirm')!.click();
    f.detectChanges();
    expect(store.closeIncident).not.toHaveBeenCalled();
    expect(el(f).querySelector('#close-alert-verdict-error')!.textContent).toContain('Choose a verdict');
  });

  it('Cancel closes the dialog, sends nothing and returns focus to the closed button', async () => {
    const f = open();
    closedBtn(f).click();
    await settle(f);
    el(f).querySelector<HTMLButtonElement>('.dlg-cancel')!.click();
    await settle(f);
    expect(dialog(f)).toBeNull();
    expect(store.closeIncident).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(closedBtn(f));
  });

  it('422: stays open with the server reason and the typed summary', async () => {
    store.closeIncident.mockReturnValue(fail(422, [{ msg: 'Value error, summary cannot contain control characters' }]));
    const f = open();
    await closeWith(f);
    expect(dialog(f)).not.toBeNull();
    expect(el(f).querySelector('.server-error')!.textContent!.trim()).toBe('summary cannot contain control characters');
    expect(el(f).querySelector<HTMLTextAreaElement>('textarea')!.value).toBe('Known scanner');
  });

  it.each([
    [429, 'Too many requests. Wait a moment, then try again.'],
    [500, 'Could not close the case. Try again.'],
    [0, 'Could not close the case. Try again.'],
  ])('%i: stays open with a retry message and the typed summary', async (status, message) => {
    store.closeIncident.mockReturnValue(fail(status));
    const f = open();
    await closeWith(f);
    expect(dialog(f)).not.toBeNull();
    expect(el(f).querySelector('.server-error')!.textContent!.trim()).toBe(message);
    expect(el(f).querySelector<HTMLTextAreaElement>('textarea')!.value).toBe('Known scanner');
    expect(store.fetchIncidents).toHaveBeenCalledTimes(1);
  });

  it.each([
    [403, 'Only the assignee, a manager or an admin can change this incident'],
    [409, 'This case is already closed'],
    [409, "This case's status changed since you loaded it"],
  ])('%i: closes the dialog, shows the reason and reloads the case', async (status, detail) => {
    store.closeIncident.mockReturnValue(fail(status, detail));
    const f = open();
    list = [{ ...CLOSED, closed_by: 'bob' }];
    await closeWith(f);
    expect(dialog(f)).toBeNull();
    expect(toast(f)).toBe(detail);
    expect(store.fetchIncidents).toHaveBeenCalledTimes(2);
    expect(f.componentInstance.selected()?.closed_by).toBe('bob');
    expect(document.activeElement).toBe(closedBtn(f));
  });

  it('404: closes the dialog and the drawer, says the case is gone and focuses the list', async () => {
    store.closeIncident.mockReturnValue(fail(404, 'Incident not found'));
    const f = open();
    list = [];
    await closeWith(f);
    await settle(f);
    expect(dialog(f)).toBeNull();
    expect(toast(f)).toBe('This case is no longer available; the list was reloaded');
    expect(f.componentInstance.selected()).toBeNull();
    expect(document.activeElement).toBe(el(f).querySelector('.inc-table'));
  });

  it('a stale status click gets 409: the reason is shown and the case reloads', async () => {
    store.patchIncident.mockReturnValue(fail(409, "This case's status changed since you loaded it"));
    const f = open();
    list = [{ ...CLOSED, closed_by: 'bob' }];   // someone else closed it meanwhile
    [...el(f).querySelectorAll<HTMLButtonElement>('.status-btn')].find(b => b.textContent?.trim() === 'contained')!.click();
    await settle(f);
    expect(store.patchIncident).toHaveBeenCalledWith('INC-7', { status: 'contained', expected_status: 'investigating' });
    expect(toast(f)).toBe("Could not update INC-7: This case's status changed since you loaded it");
    expect(store.fetchIncidents).toHaveBeenCalledTimes(2);
    expect(f.componentInstance.selected()?.status).toBe('closed');
    expect(el(f).querySelector('.resolution .verdict-badge')!.textContent!.trim()).toBe('False positive');
  });

  it('an analyst who may not work on the case cannot open the dialog', async () => {
    list = [{ ...INCIDENT, assigned_to: 'bob' }];
    const f = open(ANALYST);
    closedBtn(f).click();
    await settle(f);
    expect(dialog(f)).toBeNull();
  });
});
