import {
  Component,
  inject,
  signal,
  computed,
  ChangeDetectionStrategy,
  DestroyRef,
  ElementRef,
  Injector,
  afterNextRender,
} from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import {
  CloseAlertChoice,
  CloseAlertDialogComponent,
} from '../alerts/close-alert-dialog/close-alert-dialog.component';
import { ExportMenuComponent } from '../../shared/ui/export-menu.component';
import { FilterPillsComponent } from '../../shared/ui/filter-pills.component';
import { DrawerResize } from '../../shared/ui/drawer-resize';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { DatePipe } from '@angular/common';
import { ActivatedRoute } from '@angular/router';
import { timer } from 'rxjs';
import { ALERT_VERDICT_LABELS, AlertVerdict, Incident, SEVERITY_COLORS } from '../../shared/models/threat.models';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { DemoModeService } from '../../core/services/demo-mode.service';
import { AuthService } from '../../core/services/auth';
import { IncidentDetailComponent } from './incident-detail/incident-detail.component';
import { downloadCsv, downloadJson, downloadMarkdown, downloadPdf } from '../../core/utils/export.utils';

const CASE_GONE = 'This case is no longer available; the list was reloaded';

/** The case list: every case, or only the current user's. */
export type AssigneeView = 'all' | 'mine';

/** A refused close (403, 404, 409): the server's reason, or the 404 message. */
function caseRefusalMessage(err: HttpErrorResponse): string {
  if (err.status === 404) return CASE_GONE;
  const detail: unknown = err.error?.detail;
  return typeof detail === 'string' ? detail : 'This case changed; the list was reloaded';
}

/** A 422's reason: FastAPI's first validation message, or the route's text. */
function validationMessage(detail: unknown): string {
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    const msg: unknown = (detail[0] as { msg?: unknown } | undefined)?.msg;
    if (typeof msg === 'string') return msg.replace(/^Value error, /, '');
  }
  return 'The server refused this close';
}

/** One row of the JSON export: typed values, ISO time, null when unassigned. */
export interface IncidentExportItem {
  id: string;
  title: string;
  severity: Incident['severity'];
  status: Incident['status'];
  attack_type: Incident['attack_type'];
  source_region: string;
  event_count: number;
  assigned_to: string | null;
  created_at: string;
}

@Component({
  selector: 'app-incidents',
  standalone: true,
  imports: [DatePipe, IncidentDetailComponent, FilterPillsComponent, ExportMenuComponent, CloseAlertDialogComponent],
  templateUrl: './incidents.html',
  styleUrl: './incidents.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    '(document:mousemove)': 'drawer.move($event)',
    '(document:mouseup)': 'drawer.end()',
  },
})
export class Incidents {
  incidents = signal<Incident[]>([]);
  loading   = signal(true);
  selected = signal<Incident | null>(null);
  searchText = signal('');
  statusFilter = signal('all');
  severityFilter = signal('all');
  /** All cases, or only the ones assigned to the current user. Starts on
   *  All each time the page opens; not saved. */
  readonly assigneeView = signal<AssigneeView>('all');
  readonly me = computed(() => this.auth.currentUser()?.username ?? null);
  /** Counts on the All and Mine buttons, before the other filters. */
  readonly viewCounts = computed(() => {
    const me = this.me();
    const list = this.incidents();
    return { all: list.length, mine: me ? list.filter((i) => i.assigned_to === me).length : 0 };
  });
  readonly statuses = ['open', 'investigating', 'contained', 'closed'] as const;
  readonly severities = ['critical', 'high', 'medium', 'low'] as const;
  readonly drawer = new DrawerResize(500, 500, 700);
  toast = signal<string | null>(null);
  /** The incident named in ?id= that the list does not contain, if any. */
  readonly notFoundId = signal<string | null>(null);
  readonly demoMode = inject(DemoModeService).enabled;

  /** The case the Close dialog is open for, as it was when it opened. */
  readonly closingCase = signal<Incident | null>(null);
  readonly closeBusy = signal(false);
  /** Shown inside the dialog: a 422 reason, or a failed request to retry. */
  readonly closeError = signal<string | null>(null);
  /** The "closed" status button that opened the dialog. */
  private closeTrigger: HTMLElement | null = null;

  readonly filtered = computed(() => {
    const search = this.searchText().toLowerCase();
    const status = this.statusFilter();
    const severity = this.severityFilter();
    const mineOnly = this.assigneeView() === 'mine';
    const me = this.me();
    return this.incidents().filter(
      (i) =>
        (!search ||
          i.title.toLowerCase().includes(search) ||
          i.id.toLowerCase().includes(search)) &&
        (status === 'all' || i.status === status) &&
        (severity === 'all' || i.severity === severity) &&
        (!mineOnly || (me !== null && i.assigned_to === me)),
    );
  });

  private destroyRef = inject(DestroyRef);
  private auth = inject(AuthService);
  private store = inject(ThreatStoreService);
  private route = inject(ActivatedRoute);
  private host = inject<ElementRef<HTMLElement>>(ElementRef);
  private injector = inject(Injector);

  private readonly exportHeaders = [
    'ID',
    'Title',
    'Severity',
    'Status',
    'Type',
    'Region',
    'Events',
    'Assigned',
    'Created',
  ];
  private get exportRows(): string[][] {
    return this.filtered().map((i) => [
      i.id,
      i.title,
      i.severity,
      i.status,
      i.attack_type,
      i.source_region,
      String(i.event_count),
      i.assigned_to ?? '—',
      new Date(i.created_at).toLocaleString(),
    ]);
  }

  constructor() {
    const targetId = this.route.snapshot.queryParamMap.get('id');
    const isExisting = this.route.snapshot.queryParamMap.get('existing') === '1';

    this.store
      .fetchIncidents()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe((d) => {
        this.incidents.set(d);
        this.loading.set(false);
        if (targetId) {
          const match = d.find((i) => i.id === targetId);
          if (match) {
            this.selected.set(match);
            if (isExisting) this.showToast(`Case ${targetId} already exists — opened existing`);
          } else {
            this.notFoundId.set(targetId);
          }
        }
      });

    timer(30_000, 30_000)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(() => this.refreshList());
  }

  open(inc: Incident) {
    this.notFoundId.set(null);
    this.selected.set(inc);
  }
  dismissNotFound() {
    this.notFoundId.set(null);
  }
  close() {
    this.selected.set(null);
  }

  onIncidentChange(updated: Incident) {
    this.selected.set(updated);
    this.incidents.update((list) => list.map((i) => (i.id === updated.id ? updated : i)));
  }

  exportCsv() {
    downloadCsv(this.exportHeaders, this.exportRows, 'incidents.csv');
  }
  exportPdf() {
    downloadPdf(
      'SignalForge — Incident Report',
      this.exportHeaders,
      this.exportRows,
      'incidents.pdf',
    );
  }
  exportJson() {
    downloadJson('incidents', this.exportItems, 'incidents.json');
  }
  exportMarkdown() {
    downloadMarkdown(
      'SignalForge — Incident Report',
      this.exportHeaders,
      this.exportRows,
      'incidents.md',
    );
  }

  private get exportItems(): IncidentExportItem[] {
    return this.filtered().map((i) => ({
      id: i.id,
      title: i.title,
      severity: i.severity,
      status: i.status,
      attack_type: i.attack_type,
      source_region: i.source_region,
      event_count: i.event_count,
      assigned_to: i.assigned_to ?? null,
      created_at: new Date(i.created_at).toISOString(),
    }));
  }

  readonly severityColor = (sev: string) => SEVERITY_COLORS[sev] ?? 'var(--c-muted)';
  readonly verdictLabel = (v: AlertVerdict | null | undefined) => (v ? ALERT_VERDICT_LABELS[v] : 'No verdict');

  /** A change was refused because the case changed meanwhile (409): show
   *  the current case now instead of at the next 30-second refresh. */
  reloadAfterConflict() {
    this.refreshList();
  }

  /** A status or assignee change got 404: say so, reload, and close the
   *  drawer when the case is not in the reloaded list. */
  onCaseGone(id: string) {
    this.showToast(CASE_GONE);
    this.refreshList(id);
  }

  // ── Close a case with a verdict ───────────────────────────────

  /** The case's "closed" status button: ask for a verdict and a summary. */
  openCloseCase(trigger: HTMLElement | null) {
    const inc = this.selected();
    if (!inc || inc.status === 'closed') return;
    this.closeError.set(null);
    this.closeTrigger = trigger;
    this.closingCase.set(inc);
  }

  cancelCloseCase() {
    if (this.closeBusy()) return;
    this.closingCase.set(null);
    this.closeError.set(null);
    this.restoreCloseFocus();
  }

  confirmCloseCase(choice: CloseAlertChoice) {
    const inc = this.closingCase();
    if (!inc || this.closeBusy()) return;
    this.closeBusy.set(true);
    this.closeError.set(null);
    // The status shown when the dialog opened: a change meanwhile is a 409.
    this.store.closeIncident(inc.id, choice.verdict, choice.summary, inc.status)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (updated) => {
          this.closeBusy.set(false);
          this.closingCase.set(null);
          this.onIncidentChange(updated);
          this.restoreCloseFocus();
        },
        error: (err: unknown) => {
          this.closeBusy.set(false);
          const status = err instanceof HttpErrorResponse ? err.status : null;
          if (err instanceof HttpErrorResponse && (status === 403 || status === 404 || status === 409)) {
            // The case changed or is gone: closing it again cannot work.
            this.closingCase.set(null);
            this.showToast(caseRefusalMessage(err));
            this.refreshList(status === 404 ? inc.id : null);
            this.restoreCloseFocus();
            return;
          }
          // Keep the dialog open with the typed summary: the 422 reason, or
          // a failed request (429, 5xx, network) to retry.
          this.closeError.set(err instanceof HttpErrorResponse && status === 422
            ? validationMessage(err.error?.detail)
            : status === 429
              ? 'Too many requests. Wait a moment, then try again.'
              : 'Could not close the case. Try again.');
        },
      });
  }

  /** Back to the "closed" status button while its drawer is open, else to
   *  the case list. */
  private restoreCloseFocus() {
    const trigger = this.closeTrigger;
    this.closeTrigger = null;
    afterNextRender(() => {
      if (trigger?.isConnected && trigger.closest('.drawer-overlay.open')) {
        trigger.focus();
      } else {
        this.host.nativeElement.querySelector<HTMLElement>('.inc-table')?.focus();
      }
    }, { injector: this.injector });
  }

  /** Reloads the list; the drawer gets the reloaded copy of its case. When
   *  `goneId` (a 404) is not in the reloaded list, the drawer closes. */
  private refreshList(goneId: string | null = null) {
    this.store
      .fetchIncidents()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe((d) => {
        this.incidents.set(d);
        const sel = this.selected();
        if (sel) {
          const updated = d.find((i) => i.id === sel.id);
          if (updated) {
            this.selected.set(updated);
          } else if (goneId === sel.id) {
            this.selected.set(null);
            // Focus was in the drawer that just closed.
            afterNextRender(() => this.host.nativeElement.querySelector<HTMLElement>('.inc-table')?.focus(),
              { injector: this.injector });
          }
        }
      });
  }

  showToast(msg: string) {
    this.toast.set(msg);
    setTimeout(() => this.toast.set(null), 3500);
  }
}
