import {
  Component,
  inject,
  signal,
  computed,
  ChangeDetectionStrategy,
  DestroyRef,
  OnInit,
} from '@angular/core';
import { DrawerResize } from '../../shared/ui/drawer-resize';
import { TitleCasePipe } from '@angular/common';
import { RouterLink } from '@angular/router';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import {
  AlertStatus,
  AlertSummaryMetrics,
  DetectionSource,
  DETECTION_SOURCE_LABELS,
  SEVERITY_COLORS,
  SEVERITY_TEXT_COLORS,
  ThreatAlert,
  tint,
} from '../../shared/models/threat.models';
import { AlertDetailDrawerComponent } from './alert-detail-drawer/alert-detail-drawer.component';

type SevFilter = 'all' | 'critical' | 'high' | 'medium' | 'low';

/** Work queues over the existing statuses: Main = new,
 *  Investigation = acknowledged, Closed = dismissed. */
export type AlertTab = 'main' | 'investigation' | 'closed';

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
  imports: [TitleCasePipe, RouterLink, AlertDetailDrawerComponent],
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
  private destroyRef = inject(DestroyRef);
  readonly drawer = new DrawerResize(420, DRAWER_MIN, DRAWER_MAX);

  readonly activeTab    = signal<AlertTab>('main');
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

  readonly filtered = computed(() => {
    const sev    = this.sevFilter();
    const source = this.sourceFilter();
    return this.tabAlerts()[this.activeTab()].filter(a =>
      (sev    === 'all' || a.severity === sev)  &&
      (source === 'all' || a.detection_source === source)
    );
  });

  readonly emptyMessage = computed(() => {
    if (this.sevFilter() !== 'all' || this.sourceFilter() !== 'all') {
      return 'no alerts match the current filters';
    }
    switch (this.activeTab()) {
      case 'main':          return 'no new alerts — behavioral detection is monitoring';
      case 'investigation': return 'no alerts under investigation';
      case 'closed':        return 'no closed alerts';
    }
  });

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

  acknowledge(id: string, event: Event) {
    event.stopPropagation();
    this.store.acknowledgeAlert(id)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(updated => {
        this.store.alerts.update(list => list.map(a => a.id === id ? updated : a));
        if (this.selectedAlert()?.id === id) this.selectedAlert.set(updated);
      });
  }

  dismiss(id: string, event: Event) {
    event.stopPropagation();
    this.store.dismissAlert(id)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(updated => {
        this.store.alerts.update(list => list.filter(a => a.id !== id));
        // Moves to Closed now, so its count is right without a reload.
        if (updated?.status === 'dismissed') {
          this.dismissedAlerts.update(list => [updated, ...list.filter(a => a.id !== id)]);
        }
        if (this.selectedAlert()?.id === id) this.selectedAlert.set(null);
      });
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
