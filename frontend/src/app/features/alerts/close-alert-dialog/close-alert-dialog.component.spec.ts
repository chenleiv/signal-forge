import { TestBed, ComponentFixture } from '@angular/core/testing';
import { CloseAlertChoice, CloseAlertDialogComponent } from './close-alert-dialog.component';
import { ThreatAlert } from '../../../shared/models/threat.models';

const ALERT: ThreatAlert = {
  id: 'ALT-1', source: 'behavioral', detection_source: 'behavioral_detection',
  type: 'BruteForce', severity: 'high', ip: '203.0.113.34',
  country: 'Germany', country_code: 'DE', affected_asset: 'vpn-gw-01',
  mitre_technique: 'T1110', confidence_score: 80, risk_score: 70,
  message: 'Repeated logins', status: 'new', created_at: '2026-11-30T10:00:00Z',
  acknowledged_at: null, owner: null, taken_at: null, event_timeline: [],
};

describe('CloseAlertDialogComponent', () => {
  let fixture: ComponentFixture<CloseAlertDialogComponent>;
  let el: HTMLElement;
  let confirmed: CloseAlertChoice[];
  let cancelled: number;

  beforeEach(() => {
    TestBed.configureTestingModule({ imports: [CloseAlertDialogComponent] });
    fixture = TestBed.createComponent(CloseAlertDialogComponent);
    fixture.componentRef.setInput('alert', ALERT);
    confirmed = [];
    cancelled = 0;
    fixture.componentInstance.confirmed.subscribe(c => confirmed.push(c));
    fixture.componentInstance.cancelled.subscribe(() => cancelled++);
    document.body.appendChild(fixture.nativeElement);
    fixture.detectChanges();
    el = fixture.nativeElement as HTMLElement;
  });

  afterEach(() => fixture.nativeElement.remove());

  const dialog = () => el.querySelector<HTMLElement>('[role="dialog"]')!;
  const radios = () => [...el.querySelectorAll<HTMLInputElement>('input[type="radio"]')];
  const textarea = () => el.querySelector<HTMLTextAreaElement>('textarea')!;
  const confirmBtn = () => el.querySelector<HTMLButtonElement>('.dlg-confirm')!;
  const cancelBtn = () => el.querySelector<HTMLButtonElement>('.dlg-cancel')!;
  const pick = (i: number) => { radios()[i].click(); fixture.detectChanges(); };
  const type = (text: string) => {
    textarea().value = text;
    textarea().dispatchEvent(new Event('input'));
    fixture.detectChanges();
  };
  const key = (target: HTMLElement, k: string, shiftKey = false) => {
    const ev = new KeyboardEvent('keydown', { key: k, shiftKey, bubbles: true, cancelable: true });
    target.dispatchEvent(ev);
    fixture.detectChanges();
    return ev;
  };

  it('is a labelled modal dialog that names the alert', () => {
    const d = dialog();
    expect(d.getAttribute('aria-modal')).toBe('true');
    expect(el.querySelector(`#${d.getAttribute('aria-labelledby')}`)!.textContent!.trim()).toBe('Close alert');
    expect(el.querySelector(`#${d.getAttribute('aria-describedby')}`)!.textContent).toContain('BruteForce from 203.0.113.34');
  });

  it('labels every control', () => {
    expect(el.querySelector('fieldset legend')!.textContent).toContain('Verdict');
    expect(radios().map(r => r.closest('label')!.textContent!.trim())).toEqual(['True positive', 'False positive', 'Benign']);
    const summaryLabel = el.querySelector<HTMLLabelElement>(`label[for="${textarea().id}"]`)!;
    expect(summaryLabel.textContent).toContain('Summary');
    expect(textarea().getAttribute('aria-describedby')).toContain('close-alert-counter');
  });

  it('starts with focus on the verdict choice', () => {
    expect(document.activeElement).toBe(radios()[0]);
  });

  it('requires a verdict: submitting without one shows an error and sends nothing', () => {
    confirmBtn().click();
    fixture.detectChanges();
    expect(confirmed).toEqual([]);
    expect(el.querySelector('[role="alert"]')!.textContent).toContain('Choose a verdict');
    expect(el.querySelector('fieldset')!.getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement).toBe(radios()[0]);
    pick(1);
    expect(el.querySelector('#close-alert-verdict-error')).toBeNull();
  });

  it('sends the verdict and the trimmed summary, line breaks as spaces', () => {
    pick(1);
    type('  Known scanner\nfrom the audit  ');
    confirmBtn().click();
    expect(confirmed).toEqual([{ verdict: 'false_positive', summary: 'Known scanner from the audit' }]);
  });

  it('sends a blank summary as null', () => {
    pick(2);
    type('   ');
    confirmBtn().click();
    expect(confirmed).toEqual([{ verdict: 'benign', summary: null }]);
  });

  it('counts characters as code points and blocks a summary over 280', () => {
    const counter = () => el.querySelector('#close-alert-counter')!.textContent!.replace(/\s+/g, ' ').trim();
    expect(counter()).toBe('0 / 280 characters');
    type('\u{1F600}'.repeat(280));
    expect(counter()).toBe('280 / 280 characters');
    pick(0);
    confirmBtn().click();
    expect(confirmed.length).toBe(1);

    type('x'.repeat(281));
    expect(counter()).toBe('281 / 280 characters');
    expect(el.querySelector('.counter')!.classList).toContain('over');
    expect(textarea().getAttribute('aria-invalid')).toBe('true');
    expect(el.querySelector('#close-alert-summary-error')!.textContent).toContain('limited to 280');
    confirmBtn().click();
    expect(confirmed.length).toBe(1);
    expect(document.activeElement).toBe(textarea());
  });

  it('announces the remaining characters only near the limit', () => {
    const live = () => el.querySelector('[aria-live="polite"]')!.textContent!.trim();
    type('x'.repeat(100));
    expect(live()).toBe('');
    type('x'.repeat(270));
    expect(live()).toBe('10 characters left');
    type('x'.repeat(285));
    expect(live()).toBe('5 characters over the limit');
  });

  it('uses the singular only for exactly 1 character', () => {
    const counter = () => el.querySelector('#close-alert-counter')!.textContent!.replace(/\s+/g, ' ').trim();
    const live = () => el.querySelector('[aria-live="polite"]')!.textContent!.trim();
    const cases: [number, string][] = [
      [0, ''],
      [1, ''],
      [2, ''],
      [278, '2 characters left'],
      [279, '1 character left'],
      [280, '0 characters left'],
      [281, '1 character over the limit'],
      [282, '2 characters over the limit'],
    ];
    for (const [n, announced] of cases) {
      type('x'.repeat(n));
      expect(counter()).toBe(`${n} / 280 characters`);
      expect(live()).toBe(announced);
    }
  });

  it('refuses control characters in the summary', () => {
    pick(0);
    type('before\u0007after');
    expect(el.querySelector('#close-alert-summary-error')!.textContent).toContain('control characters');
    confirmBtn().click();
    expect(confirmed).toEqual([]);
  });

  it('closes on Escape and on Cancel', () => {
    const ev = key(textarea(), 'Escape');
    expect(cancelled).toBe(1);
    expect(ev.defaultPrevented).toBe(true);
    cancelBtn().click();
    expect(cancelled).toBe(2);
  });

  it('keeps Tab and Shift+Tab inside the dialog', () => {
    radios()[0].focus();
    let ev = key(radios()[0], 'Tab', true);   // Shift+Tab from the first stop wraps to the last
    expect(ev.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(confirmBtn());
    ev = key(confirmBtn(), 'Tab');            // Tab from the last stop wraps to the first
    expect(ev.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(radios()[0]);
    ev = key(textarea(), 'Tab');              // in the middle: the browser moves focus
    expect(ev.defaultPrevented).toBe(false);
  });

  it('treats the radio group as one tab stop: the checked radio', () => {
    pick(2);
    confirmBtn().focus();
    key(confirmBtn(), 'Tab');
    expect(document.activeElement).toBe(radios()[2]);
  });

  it('ignores a submit while busy, and shows a server error', () => {
    fixture.componentRef.setInput('busy', true);
    fixture.componentRef.setInput('serverError', 'summary is limited to 280 characters');
    fixture.detectChanges();
    pick(0);
    confirmBtn().click();
    expect(confirmed).toEqual([]);
    expect(confirmBtn().getAttribute('aria-disabled')).toBe('true');
    expect(confirmBtn().textContent!.trim()).toBe('Closing…');
    expect(el.querySelector('.server-error')!.textContent).toContain('limited to 280');
  });
});
