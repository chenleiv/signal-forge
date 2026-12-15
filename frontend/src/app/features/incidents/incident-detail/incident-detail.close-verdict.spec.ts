import { TestBed } from '@angular/core/testing';
import { signal } from '@angular/core';
import { provideRouter } from '@angular/router';
import { of } from 'rxjs';
import { IncidentDetailComponent } from './incident-detail.component';
import { ThreatStoreService } from '../../../core/services/threat-store.service';
import { AuthService } from '../../../core/services/auth';
import { CurrentUser } from '../../../core/auth/permissions';
import { Incident } from '../../../shared/models/threat.models';

/** A closed case shows its verdict, summary and closer (Resolution) and a
 *  timeline entry; a reopen sends the status shown. */

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };

const BASE: Incident = {
  id: 'INC-1', title: 't', severity: 'high', status: 'open', attack_type: 'SQLi',
  source_region: 'US', event_count: 1, assigned_to: 'alice',
  created_at: '2026-12-01T09:00:00Z', updated_at: '2026-12-01T09:00:00Z',
  mitre_tags: [], notes: [], completed_tasks: [],
};

describe('IncidentDetailComponent: verdict on a closed case', () => {
  const store = {
    getUsers: vi.fn(() => of([])),
    getUserDirectory: vi.fn(() => of([{ username: 'alice', display_name: 'Alice Chen', deleted: false }])),
    patchIncident: vi.fn((_id: string, p: Partial<Incident>) => of({ ...BASE, ...p })),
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
  const q = (f: ReturnType<typeof create>, sel: string) => (f.nativeElement as HTMLElement).querySelector<HTMLElement>(sel);

  beforeEach(() => vi.clearAllMocks());

  it('shows the verdict, summary and who closed it, as a labelled section', () => {
    const f = create({
      ...BASE, status: 'closed', verdict: 'true_positive', summary: 'Confirmed SQLi, blocked at WAF',
      closed_by: 'alice', closed_at: '2026-12-01T10:00:00Z', updated_at: '2026-12-01T10:00:00Z',
    });
    const section = q(f, 'section.resolution')!;
    expect(q(f, `#${section.getAttribute('aria-labelledby')}`)!.textContent!.trim()).toBe('Resolution');
    expect(q(f, '.verdict-badge')!.textContent!.trim()).toBe('True positive');
    expect(q(f, '.verdict-badge')!.classList).toContain('verdict-true_positive');
    expect(q(f, '.resolution-summary')!.textContent!.trim()).toBe('Confirmed SQLi, blocked at WAF');
    expect(q(f, '.resolution-meta')!.textContent).toContain('Closed by Alice Chen');
    expect(q(f, '.resolution-meta time')!.getAttribute('datetime')).toBe('2026-12-01T10:00:00Z');
  });

  it('adds the close to the timeline with its verdict', () => {
    const f = create({
      ...BASE, status: 'closed', verdict: 'benign', closed_by: 'alice', closed_at: '2026-12-01T10:00:00Z',
      updated_at: '2026-12-01T10:00:00Z',
    });
    expect(f.componentInstance.timeline().map(e => [e.type, e.label])).toEqual([
      ['close', 'Closed as Benign by Alice Chen'],
      ['status', 'Last updated'],
      ['create', 'Incident created'],
    ]);
  });

  it('a case closed before verdicts were recorded says so', () => {
    const f = create({ ...BASE, status: 'closed' });
    expect(q(f, '.verdict-badge')!.textContent!.trim()).toBe('No verdict');
    expect(q(f, '.verdict-badge')!.classList).toContain('verdict-none');
    expect(q(f, '.resolution')!.textContent).toContain('Closed before verdicts were recorded.');
    expect(f.componentInstance.timeline().some(e => e.type === 'close')).toBe(false);
  });

  it('an open case has no resolution section', () => {
    expect(q(create(BASE), '.resolution')).toBeNull();
  });

  it('a long summary wraps inside the section', () => {
    const f = create({ ...BASE, status: 'closed', verdict: 'benign', summary: 'x'.repeat(280), closed_by: 'alice' });
    const style = getComputedStyle(q(f, '.resolution-summary')!);
    expect(style.overflowWrap).toBe('anywhere');
  });

  it('the closed button asks for a verdict and sends nothing', () => {
    const f = create(BASE);
    const requested: (HTMLElement | null)[] = [];
    f.componentInstance.closeRequested.subscribe(b => requested.push(b));
    const btn = [...(f.nativeElement as HTMLElement).querySelectorAll<HTMLButtonElement>('.status-btn')]
      .find(b => b.textContent?.trim() === 'closed')!;
    btn.click();
    expect(requested).toEqual([btn]);
    expect(store.patchIncident).not.toHaveBeenCalled();
  });

  it('every status change sends the status shown', () => {
    const f = create({ ...BASE, status: 'investigating' });
    const contained = [...(f.nativeElement as HTMLElement).querySelectorAll<HTMLButtonElement>('.status-btn')]
      .find(b => b.textContent?.trim() === 'contained')!;
    contained.click();
    expect(store.patchIncident).toHaveBeenCalledWith('INC-1', { status: 'contained', expected_status: 'investigating' });
  });

  it('a reopen sends the status shown, so a change meanwhile is a 409', () => {
    const f = create({ ...BASE, status: 'closed', verdict: 'benign', closed_by: 'alice' });
    const open = [...(f.nativeElement as HTMLElement).querySelectorAll<HTMLButtonElement>('.status-btn')]
      .find(b => b.textContent?.trim() === 'open')!;
    open.click();
    expect(store.patchIncident).toHaveBeenCalledWith('INC-1', { status: 'open', expected_status: 'closed' });
  });
});
