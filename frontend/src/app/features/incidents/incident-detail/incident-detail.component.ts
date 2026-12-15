import {
  Component,
  input,
  output,
  inject,
  signal,
  computed,
  effect,
  DestroyRef,
  ChangeDetectionStrategy,
  ElementRef,
  viewChild,
} from '@angular/core';
import { DatePipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { takeUntilDestroyed, toSignal } from '@angular/core/rxjs-interop';
import { Router } from '@angular/router';
import {
  ALERT_VERDICT_LABELS,
  AlertVerdict,
  Incident,
  IncidentNote,
  IncidentStatus,
  SEVERITY_COLORS,
  SEVERITY_TEXT_COLORS,
  tint,
} from '../../../shared/models/threat.models';
import { ThreatStoreService } from '../../../core/services/threat-store.service';
import { AuthService } from '../../../core/services/auth';
import {
  Decision,
  canAssign,
  canReassign,
  canTakeIncident,
  canWorkOnIncident,
} from '../../../core/auth/permissions';

const RESPONSE_TASKS: Record<string, string[]> = {
  SQLi:       ['Isolate source IP', 'Review DB query logs', 'Check WAF rules', 'Patch vulnerable endpoints', 'Notify DBA team'],
  DDoS:       ['Enable rate limiting', 'Block source CIDR', 'Alert upstream provider', 'Scale load balancers', 'Monitor bandwidth'],
  BruteForce: ['Block source IP', 'Reset targeted accounts', 'Enforce MFA', 'Review auth logs', 'Notify account owners'],
  PortScan:   ['Block source IP', 'Audit exposed ports', 'Update firewall rules', 'Check IDS alerts'],
  Malware:    ['Isolate affected host', 'Run AV/EDR scan', 'Collect forensic artifacts', 'Revoke compromised creds', 'Notify IR team'],
};

const STATUS_FLOW: IncidentStatus[] = ['open', 'investigating', 'contained', 'closed'];

export interface TimelineEntry {
  label: string;
  at: string;
  type: 'create' | 'status' | 'note' | 'assign' | 'close';
}

/** What the Resolution section shows for a closed case. */
export interface CaseResolution {
  verdict: AlertVerdict | null;
  /** "True positive", or "No verdict" for a case closed without one. */
  verdictLabel: string;
  summary: string | null;
  closedBy: string | null;
  closedAt: string | null;
}

@Component({
  selector: 'app-incident-detail',
  standalone: true,
  imports: [DatePipe],
  templateUrl: './incident-detail.component.html',
  styleUrl: './incident-detail.component.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class IncidentDetailComponent {
  // ── inputs / outputs ──────────────────────────────────────────
  incident       = input<Incident | null>(null);
  closed         = output<void>();
  incidentChange = output<Incident>();
  /** A short message for the user when a status, assignee or task change fails. */
  updateFailed   = output<string>();
  /** The "closed" status button was pressed: the page asks for a verdict.
   *  Carries the button, so focus can return to it. */
  closeRequested = output<HTMLElement | null>();
  /** A status or assignee change got 409 (the case changed meanwhile): the
   *  page reloads the list so the drawer shows the current case. */
  conflict       = output<void>();

  // ── public signals ────────────────────────────────────────────
  notes          = signal<IncidentNote[]>([]);
  newNote        = signal('');
  completedTasks = signal<Set<number>>(new Set());

  /**
   * Built only from what the server stores: creation, the notes and the last
   * update, newest first. Status and assignee changes are not recorded with a
   * time on the server, so they are not listed; the parent replaces the
   * incident on every change and every 30-second refresh, which used to wipe
   * such entries anyway.
   */
  readonly timeline = computed<TimelineEntry[]>(() => {
    const inc = this.incident();
    if (!inc) return [];
    const entries: TimelineEntry[] = [
      { label: 'Incident created', at: inc.created_at, type: 'create' },
      ...this.notes().map(n => ({ label: `Note by ${this.displayName(n.author)}`, at: n.at, type: 'note' as const })),
    ];
    if (inc.status === 'closed' && inc.closed_at) {
      const by = inc.closed_by ? ` by ${this.displayName(inc.closed_by)}` : '';
      const label = inc.verdict ? `Closed as ${ALERT_VERDICT_LABELS[inc.verdict]}${by}` : `Closed${by}`;
      entries.push({ label, at: inc.closed_at, type: 'close' });
    }
    if (inc.updated_at !== inc.created_at) {
      entries.push({ label: 'Last updated', at: inc.updated_at, type: 'status' });
    }
    return entries.sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  });

  /** The verdict, summary and closer of a closed case; null otherwise. */
  readonly resolution = computed<CaseResolution | null>(() => {
    const inc = this.incident();
    if (!inc || inc.status !== 'closed') return null;
    const verdict = inc.verdict ?? null;
    return {
      verdict,
      verdictLabel: verdict ? ALERT_VERDICT_LABELS[verdict] : 'No verdict',
      summary: inc.summary ?? null,
      closedBy: inc.closed_by ? this.displayName(inc.closed_by) : null,
      closedAt: inc.closed_at ?? null,
    };
  });

  readonly tasks      = computed(() => RESPONSE_TASKS[this.incident()?.attack_type ?? 'SQLi'] ?? []);
  readonly statusFlow = STATUS_FLOW;

  // ── private injections ────────────────────────────────────────
  private readonly store      = inject(ThreatStoreService);
  private readonly router     = inject(Router);
  private readonly auth       = inject(AuthService);

  /** Assignable users; the server validates assigned_to against the same list. */
  readonly users = toSignal(this.store.getUsers(), { initialValue: [] });
  /** Every name ever used (incl. deleted users), so history keeps showing names. */
  private readonly directory = toSignal(this.store.getUserDirectory(), { initialValue: [] });
  /** The current assignee is a deleted user: shown, but not selectable. */
  readonly assigneeIsDeleted = computed(() => {
    const a = this.incident()?.assigned_to;
    return !!a && !!this.directory().find(u => u.username === a && u.deleted);
  });
  private readonly destroyRef = inject(DestroyRef);
  /** Present only for users who can reassign (managers and admins). */
  private readonly assigneeSelect = viewChild<ElementRef<HTMLSelectElement>>('assigneeSelect');

  // ── permissions (UX only; the server re-checks every write) ──
  private readonly user = this.auth.currentUser;
  readonly work     = computed(() => this.decide(inc => canWorkOnIncident(this.user(), inc)));
  readonly take     = computed(() => this.decide(inc => canTakeIncident(this.user(), inc)));
  readonly reassign = computed(() => canReassign(this.user()));
  /** Tooltip text for a disabled control, or null when allowed. */
  readonly reason   = (d: Decision): string | null => (d.allowed ? null : d.reason);

  // ── constructor ───────────────────────────────────────────────
  constructor() {
    effect(() => {
      const inc = this.incident();
      if (!inc) return;
      this.notes.set(inc.notes ?? []);
      this.completedTasks.set(new Set<number>(inc.completed_tasks ?? []));
    });
  }

  // ── public methods ────────────────────────────────────────────
  close() { this.closed.emit(); }

  // Every handler re-checks its permission: aria-disabled controls stay clickable.
  updateStatus(status: IncidentStatus, event?: Event) {
    const current = this.incident()?.status;
    if (!current || !this.work().allowed || current === status) return;
    if (status === 'closed') {
      // Closing asks for a verdict first (the page shows the dialog).
      const button = event?.currentTarget;
      this.closeRequested.emit(button instanceof HTMLElement ? button : null);
      return;
    }
    // Every status change sends the status shown, so a case changed meanwhile
    // (closed by someone else, for example) is a 409, not a silent change.
    this.patchAndEmit({ status, expected_status: current });
  }

  updateAssignee(value: string) {
    const inc = this.incident();
    const assigned_to = value || null;
    if (!inc || !canAssign(this.user(), inc, assigned_to).allowed) return;
    this.patchAndEmit({ assigned_to });
  }

  takeCase() {
    const me = this.user();
    if (!me || !this.take().allowed) return;
    this.patchAndEmit({ assigned_to: me.username });
  }

  toggleTask(index: number) {
    const inc = this.incident();
    if (!inc || !this.work().allowed) return;
    const wasDone = this.completedTasks().has(index);
    const next = new Set(this.completedTasks());
    if (wasDone) next.delete(index);
    else next.add(index);
    this.completedTasks.set(next);
    this.store.updateIncidentTasks(inc.id, [...next])
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        error: (err: HttpErrorResponse) => {
          console.error('[IncidentDetail] task update failed');
          // Put back only this task, so other toggles made meanwhile stay.
          this.completedTasks.update(current => {
            const rolledBack = new Set(current);
            if (wasDone) rolledBack.add(index);
            else rolledBack.delete(index);
            return rolledBack;
          });
          this.updateFailed.emit(this.failureMessage(inc.id, err));
        },
      });
  }

  addNote() {
    const text = this.newNote().trim();
    const inc  = this.incident();
    if (!text || !inc || !this.work().allowed) return;
    this.store.addIncidentNote(inc.id, text)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(note => {
        this.notes.update(n => [...n, note]);
        this.newNote.set('');
      });
  }

  investigateIp(ip: string) { this.router.navigate(['/threats'], { queryParams: { ip } }); }

  readonly severityColor = (sev: string) => SEVERITY_COLORS[sev] ?? 'var(--c-muted)';
  readonly severityTextColor = (sev: string) => SEVERITY_TEXT_COLORS[sev] ?? 'var(--c-muted)';
  // 9% and 25% match the old '18' and '40' hex alpha suffixes.
  readonly severityTint = (sev: string, pct: number) => tint(this.severityColor(sev), pct);

  displayName(username: string | null): string {
    if (!username) return 'Unassigned';
    const entry = this.directory().find(u => u.username === username);
    if (!entry) return username;
    return entry.deleted ? `${entry.display_name} (deleted)` : entry.display_name;
  }

  // ── private methods ───────────────────────────────────────────
  private decide(check: (inc: Incident) => Decision): Decision {
    const inc = this.incident();
    return inc ? check(inc) : { allowed: false, reason: 'No incident selected' };
  }

  private patchAndEmit(patch: Parameters<ThreatStoreService['patchIncident']>[1]) {
    const inc = this.incident();
    if (!inc) return;
    this.store.patchIncident(inc.id, patch)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next:  updated => this.incidentChange.emit(updated),
        error: (err: HttpErrorResponse) => {
          console.error('[IncidentDetail] patch failed');
          // The native select already shows the choice; nothing re-renders on a
          // failure, so put it back to the incident's current assignee.
          const select = this.assigneeSelect()?.nativeElement;
          if (select) select.value = this.incident()?.assigned_to ?? '';
          this.updateFailed.emit(this.failureMessage(inc.id, err));
          if (err?.status === 409) this.conflict.emit();
        },
      });
  }

  /** The server's reason when it gives one as text, otherwise a generic retry message. */
  private failureMessage(id: string, err: HttpErrorResponse): string {
    const detail = err?.error?.detail;
    return typeof detail === 'string'
      ? `Could not update ${id}: ${detail}`
      : `Could not update ${id}. Please try again.`;
  }
}
