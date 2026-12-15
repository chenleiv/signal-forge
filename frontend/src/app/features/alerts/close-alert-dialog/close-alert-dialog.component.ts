import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  afterNextRender,
  computed,
  inject,
  input,
  output,
  signal,
} from '@angular/core';
import { alertSummaryProblem, summaryLength } from '../../../core/auth/permissions';
import {
  ALERT_SUMMARY_MAX,
  ALERT_VERDICTS,
  ALERT_VERDICT_LABELS,
  AlertVerdict,
  ThreatAlert,
} from '../../../shared/models/threat.models';

export interface CloseAlertChoice {
  verdict: AlertVerdict;
  summary: string | null;
}

/** Show a "characters left" announcement only near the limit, so a screen
 *  reader is not interrupted on every key. */
const ANNOUNCE_WITHIN = 20;

/** "1 character", "0 characters", "2 characters". */
const characters = (n: number) => `${n} ${n === 1 ? 'character' : 'characters'}`;

const FOCUSABLE ='button:not([disabled]), textarea:not([disabled]), input:not([disabled])';

/**
 * Close an alert or a case with a verdict (required) and a short summary
 * (optional). For an alert, pass `alert`; for anything else (a case), pass
 * `heading`, `description` and `confirmLabel`. The defaults are the alert's.
 * A modal dialog: focus starts on the verdict choice and stays inside the
 * dialog (Tab and Shift+Tab wrap, even after a click on the backdrop moved
 * focus to the page), Escape or Cancel closes it. The parent
 * returns focus to the button that opened it. Validation mirrors the server
 * (core/auth/permissions alertSummaryProblem), which checks again.
 */
@Component({
  selector: 'app-close-alert-dialog',
  standalone: true,
  templateUrl: './close-alert-dialog.component.html',
  styleUrl: './close-alert-dialog.component.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    // On the document, not the dialog: a click on the backdrop leaves focus
    // on <body>, where a dialog listener would not hear the next Tab. The
    // listener exists only while the dialog is open.
    '(document:keydown)': 'onDocumentKeydown($event)',
  },
})
export class CloseAlertDialogComponent {
  private host = inject<ElementRef<HTMLElement>>(ElementRef);

  /** The alert being closed; its type, address and message describe it. */
  readonly alert = input<ThreatAlert | null>(null);
  readonly heading = input('Close alert');
  /** Shown under the heading instead of the alert's description. */
  readonly description = input<string | null>(null);
  readonly confirmLabel = input('Close alert');
  /** True while the close request is in flight. */
  readonly busy = input(false);
  /** Shown inside the dialog: a server refusal of the body (422), or a
   *  failed request to retry (429, 5xx, network). */
  readonly serverError = input<string | null>(null);

  readonly confirmed = output<CloseAlertChoice>();
  readonly cancelled = output<void>();

  readonly verdicts = ALERT_VERDICTS;
  readonly verdictLabels = ALERT_VERDICT_LABELS;
  readonly max = ALERT_SUMMARY_MAX;

  readonly verdict = signal<AlertVerdict | null>(null);
  readonly summary = signal('');
  /** Set by a submit without a verdict; cleared once one is chosen. */
  readonly verdictMissing = signal(false);

  /** The summary as it will be sent: line breaks and tabs become spaces. */
  private readonly normalised = computed(() => this.summary().replace(/[\r\n\t]+/g, ' ').trim());
  readonly length = computed(() => summaryLength(this.normalised()));
  readonly remaining = computed(() => this.max - this.length());
  readonly summaryProblem = computed(() => alertSummaryProblem(this.normalised()));
  readonly announcement = computed(() => {
    const left = this.remaining();
    if (left < 0) return `${characters(-left)} over the limit`;
    return left <= ANNOUNCE_WITHIN ? `${characters(left)} left` : '';
  });

  constructor() {
    afterNextRender(() => this.focusVerdict());
  }

  chooseVerdict(v: AlertVerdict) {
    this.verdict.set(v);
    this.verdictMissing.set(false);
  }

  onSummaryInput(event: Event) {
    this.summary.set((event.target as HTMLTextAreaElement).value);
  }

  submit(event: Event) {
    event.preventDefault();
    if (this.busy()) return;
    const verdict = this.verdict();
    if (verdict === null) {
      this.verdictMissing.set(true);
      this.focusVerdict();
      return;
    }
    if (this.summaryProblem()) {
      this.host.nativeElement.querySelector<HTMLTextAreaElement>('textarea')?.focus();
      return;
    }
    this.confirmed.emit({ verdict, summary: this.normalised() || null });
  }

  cancel() {
    this.cancelled.emit();
  }

  /** Escape inside the dialog closes it. */
  onKeydown(event: KeyboardEvent) {
    if (event.key !== 'Escape') return;
    event.preventDefault();
    event.stopPropagation();
    this.cancel();
  }

  /** Tab and Shift+Tab stay inside the dialog, wherever focus is: from the
   *  last or first stop they wrap, and from outside (the backdrop or the
   *  page) they go to the first or last stop. */
  onDocumentKeydown(event: KeyboardEvent) {
    if (event.key !== 'Tab') return;
    const items = this.tabStops();
    if (items.length === 0) return;
    const first = items[0];
    const last = items[items.length - 1];
    const active = document.activeElement;
    const inside = active instanceof HTMLElement && items.includes(active);
    if (event.shiftKey && (active === first || !inside)) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && (active === last || !inside)) {
      event.preventDefault();
      first.focus();
    }
  }

  /** Focusable controls in order. A radio group is one tab stop: the checked
   *  radio, or the first when none is checked, as browsers do. */
  private tabStops(): HTMLElement[] {
    const all = [...this.host.nativeElement.querySelectorAll<HTMLElement>(FOCUSABLE)];
    const radios = all.filter((el): el is HTMLInputElement => el instanceof HTMLInputElement && el.type === 'radio');
    const radioStop = radios.find(r => r.checked) ?? radios[0];
    return all.filter(el => !(el instanceof HTMLInputElement && el.type === 'radio') || el === radioStop);
  }

  private focusVerdict() {
    const radios = [...this.host.nativeElement.querySelectorAll<HTMLInputElement>('input[type="radio"]')];
    (radios.find(r => r.checked) ?? radios[0])?.focus();
  }
}
