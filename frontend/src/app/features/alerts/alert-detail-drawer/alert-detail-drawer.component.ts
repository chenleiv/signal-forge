import {
  Component,
  input,
  output,
  inject,
  signal,
  computed,
  ChangeDetectionStrategy,
  DestroyRef,
} from '@angular/core';
import { DatePipe } from '@angular/common';
import { Router } from '@angular/router';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { ThreatStoreService } from '../../../core/services/threat-store.service';
import {
  RiskFactorKey,
  ThreatAlert,
  DETECTION_SOURCE_LABELS,
  SEVERITY_COLORS,
  scoreToColor,
  scoreToTextColor,
} from '../../../shared/models/threat.models';

/** Display order and labels of the risk score's inputs. */
const RISK_FACTORS: { key: RiskFactorKey; label: string }[] = [
  { key: 'geo',             label: 'Geo risk' },
  { key: 'recent_activity', label: 'Recent activity' },
  { key: 'reputation',      label: 'IP reputation' },
  { key: 'asset',           label: 'Asset criticality' },
  { key: 'confidence',      label: 'Detection confidence' },
];

export interface RiskFactorRow {
  key: RiskFactorKey;
  label: string;
  value: number;
  /** Points this factor adds to the score: value times weight, rounded so
   *  that the rows add up to the risk score (see allocatePoints). */
  points: number;
  simulated: boolean;
}

/**
 * Whole points per factor that add up exactly to `target` (largest-remainder
 * method): round every share down, then give the missing points one each to
 * the shares with the largest fractions, ties to the earlier row. The target
 * is the server's risk score, so how the server rounded does not matter here.
 * When the shares cannot reach the target (inconsistent data), each share is
 * rounded on its own instead.
 */
export function allocatePoints(shares: number[], target: number): number[] {
  const floors = shares.map(s => Math.floor(s));
  const missing = target - floors.reduce((a, b) => a + b, 0);
  if (!Number.isInteger(missing) || missing < 0 || missing > shares.length) {
    return shares.map(s => Math.round(s));
  }
  const order = shares
    .map((s, i) => ({ i, frac: s - floors[i] }))
    .sort((a, b) => b.frac - a.frac || a.i - b.i);
  for (const { i } of order.slice(0, missing)) floors[i] += 1;
  return floors;
}

/** The risk score's inputs as display rows, with points that add up to the
 *  score; empty when the server sent none. */
export function riskFactorRows(alert: ThreatAlert | null): RiskFactorRow[] {
  const factors = alert?.risk_factors;
  if (!alert || !factors) return [];
  const present = RISK_FACTORS.filter(({ key }) => factors[key]);
  const points = allocatePoints(present.map(({ key }) => factors[key].value * factors[key].weight), alert.risk_score);
  return present.map(({ key, label }, i) => {
    const f = factors[key];
    return { key, label, value: f.value, points: points[i], simulated: f.simulated };
  });
}

@Component({
  selector: 'app-alert-detail-drawer',
  standalone: true,
  imports: [DatePipe],
  templateUrl: './alert-detail-drawer.component.html',
  styleUrl:    './alert-detail-drawer.component.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class AlertDetailDrawerComponent {
  alert        = input<ThreatAlert | null>(null);
  /** May the current user open a case from this alert (permissions:
   *  canChangeAlert, the server's rule)? Create Case is hidden when not;
   *  View Case for a case opened here stays. */
  canCreateCase = input(true);
  /** Why the last Create Case failed, set by the page; null hides it. */
  caseError    = input<string | null>(null);
  closed       = output<void>();
  caseCreated  = output<string>();
  /** Create Case failed (the error as received): the page explains it and,
   *  when the alert changed or is gone, reloads it. */
  caseFailed   = output<unknown>();

  /** The real inputs of the risk score; empty when the server sent none. */
  readonly riskFactors = computed<RiskFactorRow[]>(() => riskFactorRows(this.alert()));
  readonly hasSimulatedFactor = computed(() => this.riskFactors().some(f => f.simulated));

  readonly creatingCase = signal(false);
  readonly caseId       = signal<string | null>(null);

  readonly severityColor  = (sev: string) => SEVERITY_COLORS[sev] ?? SEVERITY_COLORS['low'];
  readonly detectionLabel = (src: string) => DETECTION_SOURCE_LABELS[src] ?? src;

  private readonly store      = inject(ThreatStoreService);
  private readonly router     = inject(Router);
  private readonly destroyRef = inject(DestroyRef);

  close() { this.closed.emit(); }

  /** Open the alert's source IP in Threat Intelligence. */
  investigateIp() {
    const ip = this.alert()?.ip;
    if (ip) this.router.navigate(['/threats'], { queryParams: { ip } });
  }

  /** Run a hunt over the stored events of the alert's source IP. */
  huntIp() {
    const ip = this.alert()?.ip;
    if (ip) this.router.navigate(['/hunting'], { queryParams: { ip } });
  }

  createCase() {
    const a = this.alert();
    if (!a) return;
    if (this.caseId()) {
      this.router.navigate(['/incidents'], { queryParams: { id: this.caseId() } });
      return;
    }
    this.creatingCase.set(true);
    this.store.createCaseFromAlert(a.id)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: inc => {
          this.creatingCase.set(false);
          this.caseId.set(inc.id);
          this.caseCreated.emit(inc.id);
          this.router.navigate(['/incidents'], { queryParams: { id: inc.id } });
        },
        error: (err: unknown) => {
          this.creatingCase.set(false);
          this.caseFailed.emit(err);
        },
      });
  }

  readonly riskColor     = scoreToColor;
  readonly riskTextColor = scoreToTextColor;

  riskLabel(score: number): string {
    if (score >= 80) return 'Critical';
    if (score >= 60) return 'High';
    if (score >= 40) return 'Medium';
    return 'Low';
  }

  timelineIcon(type: string): string {
    const map: Record<string, string> = {
      detection: '◎',
      attempt:   '✕',
      behavior:  '◆',
      alert:     '▲',
      response:  '✓',
    };
    return map[type] ?? '•';
  }
}
