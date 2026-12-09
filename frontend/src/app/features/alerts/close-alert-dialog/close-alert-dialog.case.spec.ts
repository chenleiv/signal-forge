import { TestBed, ComponentFixture } from '@angular/core/testing';
import { CloseAlertDialogComponent } from './close-alert-dialog.component';

/** The Close dialog reused for a case: its own heading, description and
 *  button text, the same verdict choice, summary rules and focus handling. */
describe('CloseAlertDialogComponent for a case', () => {
  let fixture: ComponentFixture<CloseAlertDialogComponent>;
  let el: HTMLElement;

  beforeEach(() => {
    TestBed.configureTestingModule({ imports: [CloseAlertDialogComponent] });
    fixture = TestBed.createComponent(CloseAlertDialogComponent);
    fixture.componentRef.setInput('heading', 'Close case');
    fixture.componentRef.setInput('description', 'INC-1042 · SQL Injection on 203.0.113.9');
    fixture.componentRef.setInput('confirmLabel', 'Close case');
    document.body.appendChild(fixture.nativeElement);
    fixture.detectChanges();
    el = fixture.nativeElement as HTMLElement;
  });

  afterEach(() => fixture.nativeElement.remove());

  it('names the case and the action', () => {
    const d = el.querySelector<HTMLElement>('[role="dialog"]')!;
    expect(el.querySelector(`#${d.getAttribute('aria-labelledby')}`)!.textContent!.trim()).toBe('Close case');
    expect(el.querySelector(`#${d.getAttribute('aria-describedby')}`)!.textContent!.trim())
      .toBe('INC-1042 · SQL Injection on 203.0.113.9');
    expect(el.querySelector('.dlg-confirm')!.textContent!.trim()).toBe('Close case');
  });

  it('offers the alert verdicts and starts on the verdict choice', async () => {
    await fixture.whenStable();
    const labels = [...el.querySelectorAll('.verdict-option')].map(l => l.textContent!.trim());
    expect(labels).toEqual(['True positive', 'False positive', 'Benign']);
    expect(document.activeElement).toBe(el.querySelector('input[type="radio"]'));
  });

  it('emits the verdict and the cleaned summary', () => {
    const out: unknown[] = [];
    fixture.componentInstance.confirmed.subscribe(c => out.push(c));
    el.querySelectorAll<HTMLInputElement>('input[type="radio"]')[0].click();
    const ta = el.querySelector<HTMLTextAreaElement>('textarea')!;
    ta.value = '  line one\nline two  ';
    ta.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    el.querySelector<HTMLButtonElement>('.dlg-confirm')!.click();
    expect(out).toEqual([{ verdict: 'true_positive', summary: 'line one line two' }]);
  });

  it('shows "Closing…" while busy', () => {
    fixture.componentRef.setInput('busy', true);
    fixture.detectChanges();
    expect(el.querySelector('.dlg-confirm')!.textContent!.trim()).toBe('Closing…');
  });
});
