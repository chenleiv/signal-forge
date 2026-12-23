import {
  Component,
  inject,
  signal,
  computed,
  ChangeDetectionStrategy,
  DestroyRef,
  ElementRef,
  Injector,
  OnInit,
  afterNextRender,
  effect,
  untracked,
} from '@angular/core';
import { DrawerResize } from '../../shared/ui/drawer-resize';
import { DatePipe, TitleCasePipe } from '@angular/common';
import { RouterLink } from '@angular/router';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { HttpErrorResponse } from '@angular/common/http';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { AuthService } from '../../core/services/auth';
import { canChangeAlert } from '../../core/auth/permissions';
import {
  ALERT_VERDICT_LABELS,
  AlertStatus,
  AlertSummaryMetrics,
  AlertVerdict,
  DetectionSource,
  DETECTION_SOURCE_LABELS,
  SEVERITY_COLORS,
  SEVERITY_TEXT_COLORS,
  ThreatAlert,
  tint,
} from '../../shared/models/threat.models';
import { AlertDetailDrawerComponent } from './alert-detail-drawer/alert-detail-drawer.component';
import { AlertRowDetailsComponent } from './alert-row-details/alert-row-details.component';
import { COMMAND_LINE_ROW_MAX, CutText, cutText, groupByDay, tacticViaTechnique } from './alert-row-text';
import { CloseAlertChoice, CloseAlertDialogComponent } from './close-alert-dialog/close-alert-dialog.component';

/** A 422 detail as one line: the demo's string, or the first message of the
 *  server's validation list ("Value error, …" prefix removed). */
function validationMessage(detail: unknown): string {
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    const msg: unknown = (detail[0] as { msg?: unknown } | undefined)?.msg;
    if (typeof msg === 'string') return msg.replace(/^Value error, /, '');
  }
  return 'The server refused this close';
}

const NO_LONGER_AVAILABLE = 'This alert is no longer available; the list was reloaded';

const statusOf = (err: unknown): number | null => (err instanceof HttpErrorResponse ? err.status : null);

const RETRY_ACTIONS = {
  take:  'take the alert',
  close: 'close the alert',
  case:  'create the case',
} as const;

/** A failed take, close or Create Case the user can simply retry: rate
 *  limit, server error, network error (status 0) or anything unexpected. */
function retryMessage(err: unknown, action: keyof typeof RETRY_ACTIONS): string {
  if (statusOf(err) === 429) return 'Too many requests. Wait a moment, then try again.';
  return `Could not ${RETRY_ACTIONS[action]}. Try again.`;
}

/** The alert changed (403, 409) or is gone (404). */
const isRefusal = (err: unknown): err is HttpErrorResponse =>
  err instanceof HttpErrorResponse && [403, 404, 409].includes(err.status);

/** The server's reason for a refusal, or the 404 message. */
function refusalMessage(err: HttpErrorResponse): string {
  if (err.status === 404) return NO_LONGER_AVAILABLE;
  const detail: unknown = err.error?.detail;
  return typeof detail === 'string' ? detail : 'This alert changed; the list was reloaded';
}

const createdMs = (a: ThreatAlert) => Date.parse(a.created_at) || 0;

type SevFilter = 'all' | 'critical' | 'high' | 'medium' | 'low';

/** Work queues over the existing statuses: Main = new,
 *  Investigation = acknowledged, Closed = dismissed. */
export type AlertTab = 'main' | 'investigation' | 'closed';

/** The Investigation tab: alerts the current user owns, or everyone's. */
export type InvestigationView = 'mine' | 'all';

const TAB_STATUS: Record<AlertTab, AlertStatus> = {
  main: 'new',
  investigation: 'acknowledged',
  closed: 'dismissed',
};

const TABS: { id: AlertTab; label: string }[] = [
  { id: 'main',          label: 'Main' },
  { id: 'investigation', label: 'Investigation' },
  { id: 'closed',        label: 'Closed' },
];

const DETECTION_SOURCES: DetectionSource[] = [
  'sigma_rule', 'behavioral_detection', 'threat_intelligence',
  'correlation_engine', 'yara_detection',
];

const DRAWER_MIN = 320;
const DRAWER_MAX = 700;

@Component({
  selector: 'app-alerts',
  standalone: true,
  imports: [DatePipe, TitleCasePipe, RouterLink, AlertDetailDrawerComponent, AlertRowDetailsComponent, CloseAlertDialogComponent],
  templateUrl: './alerts.html',
  styleUrl: './alerts.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    '(document:mousemove)': 'drawer.move($event)',
    '(document:mouseup)': 'drawer.end()',
    '(document:focusin)': 'onFocusIn($event)',
  },
})
export class Alerts implements OnInit {
  private store      = inject(ThreatStoreService);
  private auth       = inject(AuthService);
  private destroyRef = inject(DestroyRef);
  private injector   = inject(Injector);
  private host       = inject<ElementRef<HTMLElement>>(ElementRef);
  readonly drawer = new DrawerResize(420, DRAWER_MIN, DRAWER_MAX);

  readonly activeTab    = signal<AlertTab>('main');
  /** Starts on Mine each time the page opens; not saved. */
  readonly investigationView = signal<InvestigationView>('mine');
  /** Why a take or close failed outside the dialog: the server's reason
   *  (403, 409), a gone alert (404) or a take to retry. */
  readonly actionError = signal<string | null>(null);
  /** The alert the Close dialog is open for, or null. */
  readonly closing = signal<ThreatAlert | null>(null);
  readonly closeBusy = signal(false);
  /** Shown inside the dialog: the server's 422 reason, or a failed request
   *  to retry (429, 5xx, network), with the typed summary kept. */
  readonly closeError = signal<string | null>(null);
  private closeTrigger: HTMLElement | null = null;
  readonly me = computed(() => this.auth.currentUser()?.username ?? null);
  readonly sevFilter    = signal<SevFilter>('all');
  readonly sourceFilter = signal<DetectionSource | 'all'>('all');
  readonly caseMap      = signal<Record<string, string>>({});
  readonly selectedAlert  = signal<ThreatAlert | null>(null);
  /** Why Create Case in the drawer failed; shown in the drawer. */
  readonly drawerCaseError = signal<string | null>(null);
  /** The drawer alert whose Create Case was refused (403, 404, 409): the
   *  button stays hidden for it, even before the reload returns. */
  private readonly caseRefusedFor = signal<string | null>(null);
  /** Rows opened in place, by alert id. Several may be open; a row stays
   *  open across polls and tab changes until its alert is gone. */
  readonly expanded = signal<ReadonlySet<string>>(new Set());
  /** Create Case in an open row: the request in flight, by alert id. */
  readonly rowCaseBusy = signal<ReadonlySet<string>>(new Set());
  /** Why Create Case in an open row failed, by alert id. */
  readonly rowCaseErrors = signal<Readonly<Record<string, string>>>({});
  /** Open rows whose Create Case was refused (403, 404, 409): the button
   *  stays hidden for them, even before the reload returns. */
  private readonly rowCaseRefused = signal<ReadonlySet<string>>(new Set());
  /** The Full details button that opened the drawer, for focus on close. */
  private drawerTrigger: HTMLElement | null = null;
  /** The alert row that last had focus, to notice it leaving the list. */
  private focusedRowId: string | null = null;
  readonly summaryMetrics = signal<AlertSummaryMetrics | null>(null);
  readonly loading        = signal(true);
  /** Loaded separately for the Closed tab; the shared store.alerts (polling,
   *  dashboard, new-alert badge) keeps active alerts only. */
  readonly dismissedAlerts = signal<ThreatAlert[]>([]);
  /** False until the first Closed load returns, so its count is not a guess. */
  readonly closedLoaded = signal(false);

  readonly tabs = TABS;
  readonly severities: SevFilter[] = ['all', 'critical', 'high', 'medium', 'low'];
  readonly detectionSources = DETECTION_SOURCES;
  readonly detectionSourceLabel = (s: string) => DETECTION_SOURCE_LABELS[s] ?? s;

  /** Alerts per tab, before the severity and source filters. */
  private readonly tabAlerts = computed<Record<AlertTab, ThreatAlert[]>>(() => {
    const active = this.store.alerts();
    return {
      main:          active.filter(a => a.status === TAB_STATUS.main),
      investigation: active.filter(a => a.status === TAB_STATUS.investigation),
      closed:        this.dismissedAlerts().filter(a => a.status === TAB_STATUS.closed),
    };
  });

  /** Count on each tab; null for Closed until it has loaded. */
  readonly tabCounts = computed<Record<AlertTab, number | null>>(() => {
    const t = this.tabAlerts();
    return {
      main:          t.main.length,
      investigation: t.investigation.length,
      closed:        this.closedLoaded() ? t.closed.length : null,
    };
  });

  /** Investigation alerts the current user owns. */
  private readonly mineAlerts = computed(() => this.tabAlerts().investigation.filter(this.ownedByMe));

  /** Counts on the Mine and All buttons, before the severity and source
   *  filters, like the tab counts. The Investigation tab always counts All. */
  readonly viewCounts = computed<Record<InvestigationView, number>>(() => ({
    mine: this.mineAlerts().length,
    all:  this.tabAlerts().investigation.length,
  }));

  readonly filtered = computed(() => {
    const sev    = this.sevFilter();
    const source = this.sourceFilter();
    const tab    = this.activeTab();
    const list = tab === 'investigation' && this.investigationView() === 'mine'
      ? this.mineAlerts()
      : this.tabAlerts()[tab];
    return list.filter(a =>
      (sev    === 'all' || a.severity === sev)  &&
      (source === 'all' || a.detection_source === source)
    );
  });

  /** The shown alerts under one header per detect day (viewer's time
   *  zone), newest day first; the order inside a day is kept. */
  readonly groups = computed(() => groupByDay(this.filtered()));

  readonly tacticViaTechnique = tacticViaTechnique;

  /** The command line for the collapsed row: at most COMMAND_LINE_ROW_MAX
   *  graphemes, then "…". `cut` is also true when the server cut it. */
  commandLineRow(alert: ThreatAlert): CutText | null {
    const process = alert.endpoint?.process;
    if (!process) return null;
    const short = cutText(process.command_line, COMMAND_LINE_ROW_MAX);
    if (short.cut || !process.command_line_truncated) return short;
    return { text: short.text + '…', cut: true };
  }

  /** Mine is empty while others own alerts: say how many, so the queue
   *  does not look empty. */
  readonly othersOwnAlerts = computed(() =>
    this.activeTab() === 'investigation' && this.investigationView() === 'mine'
      ? this.viewCounts().all - this.viewCounts().mine
      : 0);

  readonly emptyMessage = computed(() => {
    if (this.sevFilter() !== 'all' || this.sourceFilter() !== 'all') {
      return 'no alerts match the current filters';
    }
    switch (this.activeTab()) {
      case 'main':          return 'no new alerts — behavioral detection is monitoring';
      case 'investigation': {
        const others = this.othersOwnAlerts();
        if (this.investigationView() === 'all') return 'no alerts under investigation';
        return others > 0
          ? `no alerts owned by you · ${others} owned by others`
          : 'no alerts owned by you';
      }
      case 'closed':        return 'no closed alerts';
    }
  });

  /** Take or close: the same rule as the server (permissions.ts). */
  readonly canChange = (alert: ThreatAlert) => canChangeAlert(this.auth.currentUser(), alert).allowed;
  /** Create Case in the drawer: the same rule, unless just refused. */
  readonly canCreateCase = (alert: ThreatAlert) => this.canChange(alert) && this.caseRefusedFor() !== alert.id;
  readonly ownedByMe = (alert: ThreatAlert) => (alert.owner ?? null) !== null && alert.owner === this.me();
  /** "{type}" or "{type} from {ip}", for the action buttons' labels. */
  readonly alertLabel = (alert: ThreatAlert) => alert.type + (alert.ip ? ` from ${alert.ip}` : '');
  readonly verdictLabel = (v: AlertVerdict | null | undefined) => (v ? ALERT_VERDICT_LABELS[v] : 'No verdict');

  readonly severityColor = (sev: string) => SEVERITY_COLORS[sev] ?? SEVERITY_COLORS['low'];
  readonly severityTextColor = (sev: string) => SEVERITY_TEXT_COLORS[sev] ?? SEVERITY_TEXT_COLORS['low'];
  // 13% matches the old '22' hex alpha suffix.
  readonly severityTint = (sev: string) => tint(this.severityColor(sev), 13);

  /** The active list before the last change, to notice alerts that left it. */
  private lastActive: ThreatAlert[] = [];

  constructor() {
    effect(() => {
      const active = this.store.alerts();
      untracked(() => this.refreshClosedIfClosedElsewhere(active));
    });

    // Open rows of alerts that are gone (closed and dropped, evicted) close.
    effect(() => {
      const known = new Set([...this.store.alerts(), ...this.dismissedAlerts()].map(a => a.id));
      untracked(() => this.forgetRowsNotIn(known));
    });

    // The list changed (a poll, a reload, a take): keep an open row where
    // it was on screen, and move focus to the list when its row left.
    effect(() => {
      const list = this.filtered();
      const tab = this.activeTab();
      untracked(() => this.afterListChange(list, tab));
    });
  }

  ngOnInit() {
    this.store.fetchAlerts()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(alerts => {
        this.store.alerts.set(alerts);
        this.loading.set(false);
      });

    this.store.fetchAlertSummary()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(m => this.summaryMetrics.set(m));

    // Once on open, so the Closed tab shows a count before it is selected.
    this.loadClosed();
  }

  timeAgo(iso: string): string {
    const diff = Date.now() - new Date(iso).getTime();
    const s = Math.floor(diff / 1000);
    if (s < 60) return `${s}s ago`;
    const m = Math.floor(s / 60);
    if (m < 60) return `${m}m ago`;
    return `${Math.floor(m / 60)}h ago`;
  }

  /** Closed (dismissed) alerts are read-only: the server accepts no status
   *  after dismissed. Reloaded each time the tab opens. */
  selectTab(tab: AlertTab) {
    this.activeTab.set(tab);
    if (tab === 'closed') this.loadClosed();
  }

  /** Tab pattern keys: arrows move between tabs (wrapping), Home and End go
   *  to the first and last; the new tab is selected and focused. */
  onTabKeydown(event: KeyboardEvent) {
    const i = TABS.findIndex(t => t.id === this.activeTab());
    const last = TABS.length - 1;
    let next: number;
    switch (event.key) {
      case 'ArrowRight': next = i === last ? 0 : i + 1; break;
      case 'ArrowLeft':  next = i === 0 ? last : i - 1; break;
      case 'Home':       next = 0; break;
      case 'End':        next = last; break;
      default: return;
    }
    event.preventDefault();
    const tab = TABS[next].id;
    this.selectTab(tab);
    const tablist = (event.currentTarget as HTMLElement | null)?.closest('[role="tablist"]');
    tablist?.querySelector<HTMLElement>(`#alerts-tab-${tab}`)?.focus();
  }

  private loadClosed(refreshSelected = false) {
    this.store.fetchAlerts({ includeDismissed: true })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(alerts => {
        const closed = alerts.filter(a => a.status === 'dismissed');
        this.dismissedAlerts.set(closed);
        this.closedLoaded.set(true);
        if (refreshSelected) this.refreshSelected(closed);
      });
  }

  /** The drawer shows the reloaded copy of its alert, when the list has it. */
  private refreshSelected(list: ThreatAlert[]) {
    const id = this.selectedAlert()?.id;
    const fresh = id ? list.find(a => a.id === id) : undefined;
    if (fresh) this.selectedAlert.set(fresh);
  }

  /** Keeps the Closed count current without a request on every poll:
   *  reloads Closed only when an alert left the active list in a way
   *  eviction cannot explain. Eviction removes the oldest-created alert of
   *  its group first, so an alert that left while an older one of the same
   *  status stayed was closed (by someone else, or in another tab). */
  private refreshClosedIfClosedElsewhere(active: ThreatAlert[]) {
    const before = this.lastActive;
    this.lastActive = active;
    if (before.length === 0 || !this.closedLoaded()) return;
    const now = new Set(active.map(a => a.id));
    const known = new Set(this.dismissedAlerts().map(a => a.id));
    const closedElsewhere = before.some(gone => {
      if (now.has(gone.id) || known.has(gone.id)) return false;
      return active.some(a => a.status === gone.status && createdMs(a) < createdMs(gone));
    });
    if (closedElsewhere) this.loadClosed();
  }

  selectAlert(alert: ThreatAlert) {
    this.selectedAlert.set(alert);
    this.drawerCaseError.set(null);
    this.caseRefusedFor.set(null);
  }

  /** Full details in an open row: the drawer, with the timeline and the
   *  risk gauge. Focus goes back to the button when the drawer closes. */
  openFullDetails(alert: ThreatAlert, trigger: HTMLElement | null) {
    this.drawerTrigger = trigger;
    this.selectAlert(alert);
  }

  closeDrawer() {
    this.selectedAlert.set(null);
    this.drawerCaseError.set(null);
    this.caseRefusedFor.set(null);
    const trigger = this.drawerTrigger;
    this.drawerTrigger = null;
    if (trigger) {
      afterNextRender(() => { if (trigger.isConnected) trigger.focus(); }, { injector: this.injector });
    }
  }

  // ── Rows opened in place ─────────────────────────────────────

  readonly isExpanded = (id: string) => this.expanded().has(id);
  readonly rowDomId = (id: string) => `alert-row-${id}`;
  readonly toggleDomId = (id: string) => `alert-toggle-${id}`;
  readonly detailsDomId = (id: string) => `alert-details-${id}`;

  /** The row's toggle button. */
  toggleRow(id: string, event: Event) {
    event.stopPropagation();
    this.expanded.update(set => {
      const next = new Set(set);
      if (!next.delete(id)) next.add(id);
      return next;
    });
  }

  /** A click on the row itself toggles it, for the mouse; the toggle button
   *  is the keyboard and screen reader control. Clicks on the row's buttons
   *  and links, inside the open details, or that end a text selection do
   *  not. */
  onRowClick(alert: ThreatAlert, event: MouseEvent) {
    const target = event.target instanceof Element ? event.target : null;
    if (target?.closest('button, a, input, select, textarea, .row-details')) return;
    if ((globalThis.getSelection?.()?.toString() ?? '') !== '') return;
    this.toggleRow(alert.id, event);
  }

  /** Escape inside an open row closes it and puts focus on its toggle. */
  collapseRow(alert: ThreatAlert, event: Event) {
    if (!this.isExpanded(alert.id) || this.closing()) return;
    event.preventDefault();
    this.toggleRow(alert.id, event);
    const toggleId = this.toggleDomId(alert.id);
    afterNextRender(() => {
      this.host.nativeElement.querySelector<HTMLElement>(`[id="${toggleId}"]`)?.focus();
    }, { injector: this.injector });
  }

  /** Remembers the row that has focus, if any. */
  onFocusIn(event: FocusEvent) {
    const target = event.target instanceof Element ? event.target : null;
    const row = target?.closest<HTMLElement>('.alert-card[data-alert-id]');
    this.focusedRowId = row && this.host.nativeElement.contains(row) ? row.dataset['alertId'] ?? null : null;
  }

  private forgetRowsNotIn(known: Set<string>) {
    const keep = (set: ReadonlySet<string>): ReadonlySet<string> => [...set].every(id => known.has(id))
      ? set : new Set([...set].filter(id => known.has(id)));
    this.expanded.update(keep);
    this.rowCaseRefused.update(keep);
    this.rowCaseBusy.update(keep);
    this.rowCaseErrors.update(errors => Object.keys(errors).every(id => known.has(id))
      ? errors
      : Object.fromEntries(Object.entries(errors).filter(([id]) => known.has(id))));
  }

  private lastTab: AlertTab | null = null;

  /** Runs before the list is drawn again. When the tab is the same and a
   *  row is open on screen, notes where it is and, once drawn, scrolls by
   *  however far it moved, so alerts added or removed above it do not move
   *  it. Then, if the row that had focus has left the list, focus goes to
   *  the list, not the page body. */
  private afterListChange(list: ThreatAlert[], tab: AlertTab) {
    const sameTab = this.lastTab === tab;
    this.lastTab = tab;
    const panel = this.host.nativeElement.querySelector<HTMLElement>('#alerts-tabpanel');
    const anchor = sameTab && panel ? this.visibleOpenRow(panel) : null;
    const focusedId = this.focusedRowId;
    if (!anchor && focusedId === null) return;
    afterNextRender(() => {
      if (anchor && panel) {
        const row = panel.querySelector<HTMLElement>(`[id="${this.rowDomId(anchor.id)}"]`);
        if (row) {
          const moved = row.getBoundingClientRect().top - anchor.top;
          if (Math.abs(moved) >= 0.5) panel.scrollTop += moved;
        }
      }
      if (focusedId !== null && !list.some(a => a.id === focusedId)) {
        const active = document.activeElement;
        if (!active || active === document.body) {
          this.focusedRowId = null;
          panel?.focus();
        }
      }
    }, { injector: this.injector });
  }

  /** The first open row whose top is inside the list's visible area, with
   *  its position on screen. */
  private visibleOpenRow(panel: HTMLElement): { id: string; top: number } | null {
    const open = this.expanded();
    if (open.size === 0) return null;
    const view = panel.getBoundingClientRect();
    for (const row of panel.querySelectorAll<HTMLElement>('.alert-card[data-alert-id]')) {
      const id = row.dataset['alertId'];
      if (!id || !open.has(id)) continue;
      const top = row.getBoundingClientRect().top;
      if (top >= view.top && top < view.bottom) return { id, top };
    }
    return null;
  }

  readonly caseIdFor = (id: string): string | null => this.caseMap()[id] ?? null;
  readonly rowCaseErrorFor = (id: string): string | null => this.rowCaseErrors()[id] ?? null;

  /** Create Case in an open row: the drawer's rule, unless just refused. */
  readonly canCreateRowCase = (alert: ThreatAlert) =>
    this.canChange(alert) && !this.rowCaseRefused().has(alert.id);

  /** Create Case from an open row. Stays on the list; the row then links to
   *  the case. Refused (403, 409) or gone (404): the reason in the row, the
   *  button hidden and the lists reloaded, as in the drawer. Otherwise
   *  (429, 5xx, network) a message to try again. */
  createRowCase(alert: ThreatAlert) {
    const id = alert.id;
    if (this.rowCaseBusy().has(id)) return;
    this.rowCaseBusy.update(set => new Set(set).add(id));
    this.setRowCaseError(id, null);
    this.store.createCaseFromAlert(id)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: incident => {
          this.clearRowCaseBusy(id);
          this.caseMap.update(m => ({ ...m, [id]: incident.id }));
        },
        error: (err: unknown) => {
          this.clearRowCaseBusy(id);
          if (isRefusal(err)) {
            this.rowCaseRefused.update(set => new Set(set).add(id));
            this.setRowCaseError(id, refusalMessage(err));
            this.reloadAfterRefusal(err.status);
            return;
          }
          this.setRowCaseError(id, retryMessage(err, 'case'));
        },
      });
  }

  private clearRowCaseBusy(id: string) {
    this.rowCaseBusy.update(set => {
      const next = new Set(set);
      next.delete(id);
      return next;
    });
  }

  private setRowCaseError(id: string, message: string | null) {
    this.rowCaseErrors.update(errors => {
      const next = { ...errors };
      if (message === null) delete next[id];
      else next[id] = message;
      return next;
    });
  }

  /** Create Case in the drawer failed. Refused (someone took or closed the
   *  alert meanwhile, 403 or 409) or gone (404): the reason, the button
   *  hidden, and the lists reloaded, as for Take and Close. Otherwise
   *  (429, 5xx, network) a message to try again. */
  onCaseFailed(err: unknown) {
    if (isRefusal(err)) {
      this.caseRefusedFor.set(this.selectedAlert()?.id ?? null);
      this.drawerCaseError.set(refusalMessage(err));
      this.reloadAfterRefusal(err.status);
      return;
    }
    this.drawerCaseError.set(retryMessage(err, 'case'));
  }

  onCaseCreated(alertId: string, incidentId: string) {
    this.caseMap.update(m => ({ ...m, [alertId]: incidentId }));
  }

  /** Take: the current user becomes the owner and the alert moves to
   *  Investigation. A manager or admin taking someone else's alert takes it
   *  over. Sends the owner shown on the card: if it changed meanwhile the
   *  server refuses (409) and the list reloads. */
  take(alert: ThreatAlert, event: Event) {
    event.stopPropagation();
    this.actionError.set(null);
    const id = alert.id;
    this.store.takeAlert(id, alert.owner ?? null)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: updated => {
          this.store.alerts.update(list => list.map(a => a.id === id ? updated : a));
          if (this.selectedAlert()?.id === id) this.selectedAlert.set(updated);
        },
        error: (err: unknown) => {
          if (statusOf(err) === 422 || this.onRefused(err)) return;
          this.actionError.set(retryMessage(err, 'take'));
        },
      });
  }

  /** Close: opens the dialog for a verdict and a summary. The button that
   *  opened it gets focus back when the dialog is cancelled. */
  openClose(alert: ThreatAlert, event: Event) {
    event.stopPropagation();
    this.actionError.set(null);
    this.closeError.set(null);
    this.closeTrigger = event.currentTarget instanceof HTMLElement ? event.currentTarget : null;
    this.closing.set(alert);
  }

  cancelClose() {
    if (this.closeBusy()) return;
    this.closing.set(null);
    this.closeError.set(null);
    this.restoreFocus();
  }

  confirmClose(choice: CloseAlertChoice) {
    const alert = this.closing();
    if (!alert || this.closeBusy()) return;
    const id = alert.id;
    this.closeBusy.set(true);
    this.closeError.set(null);
    // The owner shown when the dialog opened: a change meanwhile is a 409.
    this.store.closeAlert(id, choice.verdict, choice.summary, alert.owner ?? null)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: updated => {
          this.closeBusy.set(false);
          this.closing.set(null);
          this.store.alerts.update(list => list.filter(a => a.id !== id));
          // Moves to Closed now, so its count is right without a reload.
          if (updated?.status === 'dismissed') {
            this.dismissedAlerts.update(list => [updated, ...list.filter(a => a.id !== id)]);
          }
          if (this.selectedAlert()?.id === id) this.selectedAlert.set(null);
          this.restoreFocus();
        },
        error: (err: unknown) => {
          this.closeBusy.set(false);
          const status = statusOf(err);
          if (status === 403 || status === 404 || status === 409) {
            // The alert changed or is gone: closing it again cannot work.
            this.closing.set(null);
            this.onRefused(err);
            this.restoreFocus();
            return;
          }
          // Keep the dialog open with the typed summary: the 422 reason, or
          // a failed request (429, 5xx, network) to retry.
          this.closeError.set(err instanceof HttpErrorResponse && status === 422
            ? validationMessage(err.error?.detail)
            : retryMessage(err, 'close'));
        },
      });
  }

  /** Back to the Close button, or to the list when the card has gone
   *  (closed, or moved by a reload). */
  private restoreFocus() {
    const trigger = this.closeTrigger;
    this.closeTrigger = null;
    // After the next render, so a closed card is already gone.
    afterNextRender(() => {
      if (trigger?.isConnected) {
        trigger.focus();
      } else {
        this.host.nativeElement.querySelector<HTMLElement>('#alerts-tabpanel')?.focus();
      }
    }, { injector: this.injector });
  }

  /** The alert changed or is gone: someone else took or closed it first
   *  (403 or 409: the server's reason), or it was evicted (404). Reloads the
   *  list, so the card shows the real state, and on a 409 the Closed tab
   *  too. False for any other error. */
  private onRefused(err: unknown): boolean {
    if (!isRefusal(err)) return false;
    this.actionError.set(refusalMessage(err));
    this.reloadAfterRefusal(err.status);
    return true;
  }

  /** Reloads the active list, and on a 409 the Closed tab; the drawer gets
   *  the reloaded copy of its alert. */
  private reloadAfterRefusal(status: number) {
    this.store.fetchAlerts()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(alerts => {
        this.store.alerts.set(alerts);
        this.refreshSelected(alerts);
      });
    if (status === 409) this.loadClosed(true);
  }

}
