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
} from '@angular/core';
import { DrawerResize } from '../../shared/ui/drawer-resize';
import { TitleCasePipe } from '@angular/common';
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
  imports: [TitleCasePipe, RouterLink, AlertDetailDrawerComponent, CloseAlertDialogComponent],
  templateUrl: './alerts.html',
  styleUrl: './alerts.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    '(document:mousemove)': 'drawer.move($event)',
    '(document:mouseup)': 'drawer.end()',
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
  /** The server's reason when a take or dismiss is refused (403 or 409). */
  readonly actionError = signal<string | null>(null);
  /** The alert the Close dialog is open for, or null. */
  readonly closing = signal<ThreatAlert | null>(null);
  readonly closeBusy = signal(false);
  /** The server's 422 reason, shown inside the dialog. */
  readonly closeError = signal<string | null>(null);
  private closeTrigger: HTMLElement | null = null;
  readonly me = computed(() => this.auth.currentUser()?.username ?? null);
  readonly sevFilter    = signal<SevFilter>('all');
  readonly sourceFilter = signal<DetectionSource | 'all'>('all');
  readonly caseMap      = signal<Record<string, string>>({});
  readonly selectedAlert  = signal<ThreatAlert | null>(null);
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
  private readonly mineAlerts = computed(() =>
    this.tabAlerts().investigation.filter(a => (a.owner ?? null) !== null && a.owner === this.me()));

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
  readonly ownedByMe = (alert: ThreatAlert) => (alert.owner ?? null) !== null && alert.owner === this.me();
  readonly verdictLabel = (v: AlertVerdict | null | undefined) => (v ? ALERT_VERDICT_LABELS[v] : 'No verdict');

  readonly severityColor = (sev: string) => SEVERITY_COLORS[sev] ?? SEVERITY_COLORS['low'];
  readonly severityTextColor = (sev: string) => SEVERITY_TEXT_COLORS[sev] ?? SEVERITY_TEXT_COLORS['low'];
  // 13% matches the old '22' hex alpha suffix.
  readonly severityTint = (sev: string) => tint(this.severityColor(sev), 13);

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

  private loadClosed() {
    this.store.fetchAlerts({ includeDismissed: true })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(alerts => {
        this.dismissedAlerts.set(alerts.filter(a => a.status === 'dismissed'));
        this.closedLoaded.set(true);
      });
  }

  selectAlert(alert: ThreatAlert) {
    this.selectedAlert.set(alert);
  }

  closeDrawer() {
    this.selectedAlert.set(null);
  }

  onCaseCreated(alertId: string, incidentId: string) {
    this.caseMap.update(m => ({ ...m, [alertId]: incidentId }));
  }

  /** Take: the current user becomes the owner and the alert moves to
   *  Investigation. A manager or admin taking someone else's alert takes it
   *  over. */
  take(id: string, event: Event) {
    event.stopPropagation();
    this.actionError.set(null);
    this.store.takeAlert(id)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: updated => {
          this.store.alerts.update(list => list.map(a => a.id === id ? updated : a));
          if (this.selectedAlert()?.id === id) this.selectedAlert.set(updated);
        },
        error: (err: unknown) => this.onRefused(err),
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
    this.store.closeAlert(id, choice.verdict, choice.summary)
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
          if (err instanceof HttpErrorResponse && err.status === 422) {
            // The body was refused: keep the dialog open with the reason.
            this.closeError.set(validationMessage(err.error?.detail));
            return;
          }
          this.closing.set(null);
          this.onRefused(err);
          this.restoreFocus();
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

  /** Someone else took or closed the alert first (403 or 409): show the
   *  server's reason and reload, so the card shows the real owner. */
  private onRefused(err: unknown) {
    if (!(err instanceof HttpErrorResponse) || (err.status !== 403 && err.status !== 409)) return;
    const detail: unknown = err.error?.detail;
    this.actionError.set(typeof detail === 'string' ? detail : 'This alert changed; the list was reloaded');
    this.store.fetchAlerts()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(alerts => this.store.alerts.set(alerts));
  }

  createCase(id: string, event: Event) {
    event.stopPropagation();
    this.store.createCaseFromAlert(id)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(incident => {
        this.caseMap.update(m => ({ ...m, [id]: incident.id }));
      });
  }

}
