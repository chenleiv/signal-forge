import { TestBed, ComponentFixture } from '@angular/core/testing';
import { computed, signal } from '@angular/core';
import { provideRouter } from '@angular/router';
import { Observable, of } from 'rxjs';

import { Alerts } from './alerts';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { AuthService } from '../../core/services/auth';
import { CurrentUser } from '../../core/auth/permissions';
import { AlertEndpoint, AlertStatus, ThreatAlert } from '../../shared/models/threat.models';

/** EDR-style alert rows: captioned cells, the command line as text only
 *  (never HTML), cut safely on the row and whole in the open row, the
 *  fallback cells without a command line, and date headers across the
 *  tabs and Mine/All. Times without "Z" are local, so the days and the
 *  shown times do not depend on the machine's time zone. */

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };

const HOSTILE = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=2</script>&lt;b&gt;';

function endpoint(command_line: string, extra: Partial<AlertEndpoint['process']> = {}): AlertEndpoint {
  return {
    hostname: 'WS-DEV-014', os: 'windows', user: 'CORP\\j.alvarez', simulated: true,
    process: {
      guid: 'p-0000000000000001', pid: 4120, name: 'powershell.exe', command_line,
      command_line_truncated: false, parent_guid: 'p-0000000000000002', parent_name: 'winword.exe',
      ...extra,
    },
  };
}

function makeAlert(id: string, status: AlertStatus, created_at: string, extra: Partial<ThreatAlert> = {}): ThreatAlert {
  return {
    id, source: 'rule', detection_source: 'sigma_rule', type: 'Malware', severity: 'high', ip: '203.0.113.34',
    country: 'Germany', country_code: 'DE', affected_asset: 'Dev Workstation', mitre_technique: 'T1059',
    mitre_tactic: 'Execution', mitre_tactic_id: 'TA0002', mitre_technique_name: 'Command and Scripting Interpreter',
    confidence_score: 80, risk_score: 60, message: `alert ${id}`, status, created_at,
    acknowledged_at: null, owner: null, event_timeline: [],
    endpoint: endpoint('powershell.exe -NoP -Enc SQBFAFgA'),
    ...extra,
  };
}

describe('Alerts: EDR-style rows', () => {
  let active: ThreatAlert[];
  let closed: ThreatAlert[];
  let alerts: ReturnType<typeof signal<ThreatAlert[]>>;
  let fixture: ComponentFixture<Alerts>;
  let el: HTMLElement;

  function setUp() {
    alerts = signal<ThreatAlert[]>([]);
    const fetchAlerts = vi.fn((opts?: { includeDismissed?: boolean }): Observable<ThreatAlert[]> =>
      of(opts?.includeDismissed ? [...active, ...closed] : active));
    TestBed.configureTestingModule({
      imports: [Alerts],
      providers: [
        provideRouter([]),
        { provide: AuthService, useValue: { currentUser: signal<CurrentUser | null>(ALICE) } },
        { provide: ThreatStoreService, useValue: {
          alerts,
          newAlertCount: computed(() => alerts().filter(a => a.status === 'new').length),
          fetchAlerts,
          fetchAlertSummary: () => of({
            active_threats: 1, critical_alerts: 0, mttr_min: null, top_attack_type: 'Malware', blocked_indicators: 0,
          }),
          takeAlert: vi.fn(), closeAlert: vi.fn(), createCaseFromAlert: vi.fn(),
        } },
      ],
    });
    fixture = TestBed.createComponent(Alerts);
    document.body.appendChild(fixture.nativeElement);
    fixture.detectChanges();
    el = fixture.nativeElement as HTMLElement;
  }

  beforeEach(() => {
    active = [makeAlert('ALT-1', 'new', '2026-12-21T09:00:44')];
    closed = [];
    delete (window as { __pwned?: number }).__pwned;
  });

  afterEach(() => fixture?.nativeElement.remove());

  const row = (id: string) => el.querySelector<HTMLElement>(`.alert-card[data-alert-id="${id}"]`)!;
  const cell = (id: string, caption: string) =>
    [...row(id).querySelectorAll<HTMLElement>('.cell')]
      .find(c => c.querySelector('.cell-cap')?.textContent?.trim() === caption);
  const value = (id: string, caption: string) => cell(id, caption)?.querySelector('.cell-val')?.textContent?.trim();
  const click = (target: HTMLElement) => {
    target.click();
    fixture.detectChanges();
  };
  const open = (id: string) => click(row(id).querySelector<HTMLButtonElement>('.row-toggle')!);
  const tab = (name: string) =>
    click([...el.querySelectorAll<HTMLButtonElement>('[role="tab"]')].find(t => t.textContent!.includes(name))!);
  const headers = () => [...el.querySelectorAll('.date-header .date-label')].map(h => h.textContent!.trim());

  it('the first line has the captioned cells in reading order', () => {
    setUp();
    const captions = [...row('ALT-1').querySelectorAll('.card-top .cell-cap')].map(c => c.textContent!.trim());
    expect(captions).toEqual(['Severity', 'Detect time', 'Process on host', 'Tactic via technique', 'Command line']);
    expect(value('ALT-1', 'Severity')).toBe('High');
    expect(value('ALT-1', 'Detect time')).toBe('09:00:44');
    expect(cell('ALT-1', 'Detect time')!.querySelector('time')!.getAttribute('datetime')).toBe('2026-12-21T09:00:44');
    expect(value('ALT-1', 'Process on host')).toBe('powershell.exe on WS-DEV-014 by CORP\\j.alvarez');
    expect(value('ALT-1', 'Tactic via technique')).toBe('Execution via Command and Scripting Interpreter');
    expect(value('ALT-1', 'Command line')).toBe('powershell.exe -NoP -Enc SQBFAFgA');
  });

  it('the second line keeps the source, type, IP, risk, message and Take and Close', () => {
    setUp();
    const bottom = row('ALT-1').querySelector('.card-bottom')!;
    expect(bottom.querySelector('.source-chip')!.textContent!.trim()).toBe('Sigma Rule');
    expect(bottom.querySelector('.alert-type')!.textContent!.trim()).toBe('Malware');
    expect(bottom.querySelector('.alert-ip')!.textContent!.trim()).toBe('203.0.113.34');
    expect(bottom.querySelector('.risk-score-badge')!.textContent!.trim()).toBe('Risk score 60');
    expect(bottom.querySelector('.alert-message')!.textContent!.trim()).toBe('alert ALT-1');
    const names = [...bottom.querySelectorAll('button')].map(b => b.textContent!.trim());
    expect(names).toEqual(['Take', 'Close']);
  });

  it('renders a hostile command line as text: no element, no script run', () => {
    active = [makeAlert('ALT-1', 'new', '2026-12-21T09:00:44', { endpoint: endpoint(HOSTILE) })];
    setUp();
    const code = cell('ALT-1', 'Command line')!.querySelector('code')!;
    expect(code.textContent).toBe(HOSTILE);
    expect(code.children.length).toBe(0);
    expect(el.querySelector('.alert-card img, .alert-card script')).toBeNull();

    open('ALT-1');
    const full = row('ALT-1').querySelector<HTMLElement>('.cmd-full')!;
    expect(full.textContent).toBe(HOSTILE);
    expect(full.children.length).toBe(0);
    expect(el.querySelector('.alert-card img, .alert-card script')).toBeNull();
    expect((window as { __pwned?: number }).__pwned).toBeUndefined();
  });

  it('renders hostile host, user and process names as text', () => {
    const ep = endpoint('x', { name: '<b>evil.exe</b>' });
    active = [makeAlert('ALT-1', 'new', '2026-12-21T09:00:44', {
      endpoint: { ...ep, hostname: '<i>H</i>', user: '<u>U</u>' },
    })];
    setUp();
    expect(value('ALT-1', 'Process on host')).toBe('<b>evil.exe</b> on <i>H</i> by <u>U</u>');
    expect(cell('ALT-1', 'Process on host')!.querySelector('b, i, u')).toBeNull();
  });

  it('cuts a long command line on the row, says so, and shows all of it when open', () => {
    const long = 'A'.repeat(150) + '😀'.repeat(30);
    active = [makeAlert('ALT-1', 'new', '2026-12-21T09:00:44', { endpoint: endpoint(long) })];
    setUp();
    const shown = value('ALT-1', 'Command line')!;
    expect(shown).toBe('A'.repeat(150) + '😀'.repeat(10) + '…');
    expect(cell('ALT-1', 'Command line')!.querySelector('.sr-only')!.textContent!.trim())
      .toBe('(truncated; the full command line is in the details)');

    open('ALT-1');
    expect(row('ALT-1').querySelector('.cmd-full')!.textContent).toBe(long);
  });

  it('a short command line has no truncation note', () => {
    setUp();
    expect(cell('ALT-1', 'Command line')!.querySelector('.sr-only')).toBeNull();
  });

  it('a command line the server cut shows an ellipsis, the note and the open-row notice', () => {
    active = [makeAlert('ALT-1', 'new', '2026-12-21T09:00:44', {
      endpoint: endpoint('short', { command_line_truncated: true }),
    })];
    setUp();
    expect(value('ALT-1', 'Command line')).toBe('short…');
    expect(cell('ALT-1', 'Command line')!.querySelector('.sr-only')).not.toBeNull();
    open('ALT-1');
    expect(row('ALT-1').querySelector('.cmd-note')!.textContent!.trim())
      .toBe('The server cut this command line at 1024 characters.');
  });

  it('the command line is isolated left to right', () => {
    setUp();
    expect(cell('ALT-1', 'Command line')!.querySelector('code')!.getAttribute('dir')).toBe('ltr');
    open('ALT-1');
    expect(row('ALT-1').querySelector('.cmd-full')!.getAttribute('dir')).toBe('ltr');
  });

  it('without a process: Detection, then Hostname, User name and Source IP', () => {
    active = [makeAlert('ALT-1', 'new', '2026-12-21T09:00:44', {
      type: 'DDoS', mitre_technique: 'T1498', mitre_tactic: 'Impact', mitre_technique_name: 'Network Denial of Service',
      endpoint: { hostname: 'WEB-01', os: 'windows', user: null, process: null, simulated: true },
    })];
    setUp();
    const captions = [...row('ALT-1').querySelectorAll('.card-top .cell-cap')].map(c => c.textContent!.trim());
    expect(captions).toEqual(['Severity', 'Detect time', 'Detection', 'Tactic via technique', 'Hostname', 'User name', 'Source IP']);
    expect(value('ALT-1', 'Detection')).toBe('DDoS on WEB-01');
    expect(value('ALT-1', 'Hostname')).toBe('WEB-01');
    expect(value('ALT-1', 'User name')).toBe('—');
    expect(value('ALT-1', 'Source IP')).toBe('203.0.113.34');
    expect(value('ALT-1', 'Tactic via technique')).toBe('Impact via Network Denial of Service');
  });

  it('an alert from an older server (no endpoint, no tactic) still renders', () => {
    active = [makeAlert('ALT-1', 'new', '2026-12-21T09:00:44', {
      endpoint: undefined, mitre_tactic: undefined, mitre_tactic_id: undefined, mitre_technique_name: undefined, ip: null,
    })];
    setUp();
    expect(value('ALT-1', 'Detection')).toBe('Malware on Dev Workstation');
    expect(value('ALT-1', 'Hostname')).toBe('Dev Workstation');
    expect(value('ALT-1', 'Source IP')).toBe('—');
    expect(value('ALT-1', 'Tactic via technique')).toBe('T1059');
    open('ALT-1');
    expect(row('ALT-1').querySelector('.endpoint')).toBeNull();
  });

  it('the open row shows the endpoint, marked simulated, and the tactic', () => {
    setUp();
    open('ALT-1');
    const section = row('ALT-1').querySelector<HTMLElement>('.endpoint')!;
    expect(section.querySelector('.endpoint-sim')!.textContent!.trim()).toBe('Simulated');
    const facts = Object.fromEntries([...section.querySelectorAll('.fact')].map(f =>
      [f.querySelector('dt')!.textContent!.trim(), f.querySelector('dd')!.textContent!.replace(/\s+/g, ' ').trim()]));
    expect(facts).toEqual({
      'Hostname': 'WS-DEV-014', 'Operating system': 'Windows', 'User name': 'CORP\\j.alvarez',
      'Process': 'powershell.exe · PID 4120', 'Parent process': 'winword.exe',
    });
    const heading = section.querySelector('h3')!;
    expect(section.getAttribute('aria-labelledby')).toBe(heading.id);
    const cmd = section.querySelector<HTMLElement>('.cmd-block')!;
    expect(cmd.getAttribute('role')).toBe('group');
    expect(el.querySelector(`[id="${cmd.getAttribute('aria-labelledby')}"]`)!.textContent!.trim()).toBe('Command line');
    expect(row('ALT-1').textContent).toContain('Execution (TA0002)');
  });

  it('groups rows under absolute date headers, newest day first', () => {
    active = [
      makeAlert('ALT-3', 'new', '2026-12-21T09:00:44'),
      makeAlert('ALT-2', 'new', '2026-12-20T15:34:51'),
      makeAlert('ALT-1', 'new', '2026-12-20T14:01:45'),
    ];
    setUp();
    expect(headers()).toEqual(['Dec 21, 2026', 'Dec 20, 2026']);
    const groups = [...el.querySelectorAll<HTMLElement>('.date-group')];
    expect(groups.map(g => [...g.querySelectorAll('.alert-card')].map(c => c.getAttribute('data-alert-id'))))
      .toEqual([['ALT-3'], ['ALT-2', 'ALT-1']]);
    expect(groups.map(g => g.querySelector('.date-count')!.textContent!.trim())).toEqual(['1 alert', '2 alerts']);
    // Each group is named by its heading.
    for (const g of groups) {
      expect(g.getAttribute('role')).toBe('group');
      expect(el.querySelector(`[id="${g.getAttribute('aria-labelledby')}"]`)!.tagName).toBe('H2');
    }
  });

  it('groups each tab and Mine/All by what it shows; the tab counts are unchanged', () => {
    active = [
      makeAlert('ALT-4', 'new', '2026-12-21T09:00:00'),
      makeAlert('ALT-3', 'acknowledged', '2026-12-20T09:00:00', { owner: 'alice' }),
      makeAlert('ALT-2', 'acknowledged', '2026-12-19T09:00:00', { owner: 'bob' }),
    ];
    closed = [makeAlert('ALT-1', 'dismissed', '2026-12-18T09:00:00')];
    setUp();
    expect(headers()).toEqual(['Dec 21, 2026']);

    tab('Investigation');
    expect(headers()).toEqual(['Dec 20, 2026']);   // Mine: alice's alert only
    click([...el.querySelectorAll<HTMLButtonElement>('.view-toggle .view-btn')].find(b => b.textContent!.trim().startsWith('All'))!);
    expect(headers()).toEqual(['Dec 20, 2026', 'Dec 19, 2026']);

    tab('Closed');
    expect(headers()).toEqual(['Dec 18, 2026']);
    const counts = [...el.querySelectorAll('[role="tab"] .tab-count')].map(c => c.textContent!.trim());
    expect(counts).toEqual(['1', '2', '1']);
  });

  it('no alerts: the empty message and no header', () => {
    active = [];
    setUp();
    expect(headers()).toEqual([]);
    expect(el.querySelector('.empty-state')!.textContent).toContain('no new alerts');
  });

  it('a poll adds a new day above without recreating the existing row', () => {
    active = [makeAlert('ALT-1', 'new', '2026-12-20T14:01:45')];
    setUp();
    const before = row('ALT-1');
    open('ALT-1');
    alerts.set([makeAlert('ALT-2', 'new', '2026-12-21T09:00:44'), ...active]);
    fixture.detectChanges();
    expect(headers()).toEqual(['Dec 21, 2026', 'Dec 20, 2026']);
    expect(row('ALT-1')).toBe(before);   // same element: focus and open state kept
    expect(row('ALT-1').querySelector('.row-toggle')!.getAttribute('aria-expanded')).toBe('true');
  });
});
