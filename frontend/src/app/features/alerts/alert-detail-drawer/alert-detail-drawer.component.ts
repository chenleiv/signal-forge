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
  /** Points this factor adds to the score: value times weight, rounded. */
  points: number;
  simulated: boolean;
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
  closed       = output<void>();
  caseCreated  = output<string>();

  /** The real inputs of the risk score; empty when the server sent none. */
  readonly riskFactors = computed<RiskFactorRow[]>(() => {
    const factors = this.alert()?.risk_factors;
    if (!factors) return [];
    return RISK_FACTORS
      .filter(({ key }) => factors[key])
      .map(({ key, label }) => {
        const f = factors[key];
        return { key, label, value: f.value, points: Math.round(f.value * f.weight), simulated: f.simulated };
      });
  });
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
        error: () => this.creatingCase.set(false),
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
