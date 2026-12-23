import { ChangeDetectionStrategy, Component, computed, inject, input, output } from '@angular/core';
import { DatePipe, TitleCasePipe } from '@angular/common';
import { Router, RouterLink } from '@angular/router';
import {
  DETECTION_SOURCE_LABELS,
  EndpointOs,
  ThreatAlert,
  scoreToTextColor,
} from '../../../shared/models/threat.models';
import { RiskFactorRow, riskFactorRows } from '../alert-detail-drawer/alert-detail-drawer.component';

const OS_LABELS: Record<EndpointOs, string> = { windows: 'Windows', linux: 'Linux' };

/**
 * The details of an alert row opened in place on the alerts page: the facts,
 * the risk factors, Create Case (with the drawer's rule and failure handling,
 * which the page owns), the IP pivots and Full details, which opens the
 * drawer. Take and Close stay on the row itself.
 */
@Component({
  selector: 'app-alert-row-details',
  standalone: true,
  imports: [DatePipe, TitleCasePipe, RouterLink],
  templateUrl: './alert-row-details.component.html',
  styleUrl: './alert-row-details.component.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class AlertRowDetailsComponent {
  readonly alert = input.required<ThreatAlert>();
  /** May the current user open a case from this alert (permissions:
   *  canChangeAlert), and was it not just refused? */
  readonly canCreateCase = input(false);
  /** The case opened from this alert in this page, if any. */
  readonly caseId = input<string | null>(null);
  readonly caseBusy = input(false);
  /** Why the last Create Case failed; null hides it. */
  readonly caseError = input<string | null>(null);

  readonly createCase = output<void>();
  /** Full details: the button that asked, so focus can return to it. */
  readonly fullDetails = output<HTMLElement | null>();

  private readonly router = inject(Router);

  readonly riskFactors = computed<RiskFactorRow[]>(() => riskFactorRows(this.alert()));
  readonly hasSimulatedFactor = computed(() => this.riskFactors().some(f => f.simulated));

  /** "{type}" or "{type} from {ip}", for the buttons' accessible names. */
  readonly label = computed(() => {
    const a = this.alert();
    return a.type + (a.ip ? ` from ${a.ip}` : '');
  });

  readonly detectionLabel = (src: string) => DETECTION_SOURCE_LABELS[src] ?? src;
  readonly osLabel = (os: EndpointOs) => OS_LABELS[os] ?? os;
  readonly riskTextColor = scoreToTextColor;

  riskLabel(score: number): string {
    if (score >= 80) return 'Critical';
    if (score >= 60) return 'High';
    if (score >= 40) return 'Medium';
    return 'Low';
  }

  investigateIp() {
    const ip = this.alert().ip;
    if (ip) this.router.navigate(['/threats'], { queryParams: { ip } });
  }

  huntIp() {
    const ip = this.alert().ip;
    if (ip) this.router.navigate(['/hunting'], { queryParams: { ip } });
  }

  openFullDetails(event: Event) {
    this.fullDetails.emit(event.currentTarget instanceof HTMLElement ? event.currentTarget : null);
  }
}
