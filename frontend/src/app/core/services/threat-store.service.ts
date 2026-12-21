import { Injectable, computed, inject, signal } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import {
  IpHistory,
  IpGeo,
  RelatedIp,
  ThreatEvent,
  ThreatStats,
  Incident,
  IncidentNote,
  IncidentStatus,
  HuntQuery,
  SavedHunt,
  HuntResult,
  DetectionRule,
  ThreatAlert,
  AlertVerdict,
  AlertSummaryMetrics,
  UserSummary,
  UserDirectoryEntry,
  NewUser,
  UserRole,
} from '../../shared/models/threat.models';
import { SettingsService } from './settings.service';

@Injectable({ providedIn: 'root' })
export class ThreatStoreService {
  private http = inject(HttpClient);
  private settingsSvc = inject(SettingsService);

  readonly events = signal<ThreatEvent[]>([]);
  readonly stats = signal<ThreatStats | null>(null);
  readonly frozen = signal(false);

  readonly criticalCount = computed(
    () => this.events().filter((e) => e.threat_level === 'critical').length,
  );
  readonly highCount = computed(
    () => this.events().filter((e) => e.threat_level === 'high').length,
  );
  readonly trackedIPs = computed(() => new Set(this.events().map((e) => e.ip)).size);

  readonly activeRegions = computed(() => new Set(this.events().map((e) => e.region)).size);

  readonly eventsPerMinute = computed(() => {
    const buckets = this.stats()?.events_per_min;
    if (!buckets?.length) return 0;
    return buckets[buckets.length - 1].count;
  });

  readonly alerts = signal<ThreatAlert[]>([]);

  readonly newAlertCount = computed(
    () => this.alerts().filter(a => a.status === 'new').length
  );

  addEvent(event: ThreatEvent) {
    if (this.frozen()) return;
    const size = this.settingsSvc.settings().bufferSize;
    this.events.update((list) => [event, ...list].slice(0, size));
  }

  toggleFreeze() {
    this.frozen.update((v) => !v);
  }

  refreshStats() {
    return this.http.get<ThreatStats>('/api/stats');
  }

  fetchIpHistory(ip: string) {
    return this.http.get<IpHistory>(`/api/ip/${ip}/history`);
  }

  fetchAiSummary(ip: string) {
    return this.http.get<{ summary: string | null }>(`/api/ip/${ip}/ai-summary`);
  }

  fetchIpGeo(ip: string) {
    return this.http.get<IpGeo>(`/api/ip/${ip}/geo`);
  }

  fetchRelatedIps(ip: string) {
    return this.http.get<{ related: RelatedIp[] }>(`/api/ip/${ip}/related`);
  }

  getBlockStatus(ip: string) {
    return this.http.get<{ blocked: boolean; ip: string }>(`/api/ip/${ip}/block`);
  }

  blockIp(ip: string) {
    return this.http.post<{ blocked: boolean; ip: string }>(`/api/ip/${ip}/block`, {});
  }

  unblockIp(ip: string) {
    return this.http.delete<{ blocked: boolean; ip: string }>(`/api/ip/${ip}/block`);
  }

  executeCommand(command: string) {
    return this.http.post<{ output: string }>('/api/command', { command });
  }

  fetchIncidents() {
    return this.http.get<Incident[]>('/api/incidents');
  }

  getUsers() {
    return this.http.get<UserSummary[]>('/api/users');
  }

  /** Includes deleted users, so history can keep showing their names. */
  getUserDirectory() {
    return this.http.get<UserDirectoryEntry[]>('/api/users/directory');
  }

  createUser(user: NewUser) {
    return this.http.post<UserSummary>('/api/users', user);
  }

  /** Admin: change role and/or reset password (signs the user out). */
  updateUser(username: string, patch: { role?: UserRole; password?: string }) {
    return this.http.patch<UserSummary>(`/api/users/${encodeURIComponent(username)}`, patch);
  }

  deleteUser(username: string) {
    return this.http.delete<{ ok: boolean }>(`/api/users/${encodeURIComponent(username)}`);
  }

  patchIncident(
    id: string,
    patch: {
      status?: IncidentStatus;
      assigned_to?: string | null;
      expected_status?: IncidentStatus;
      /** The assignee the caller saw (null: unassigned); a change meanwhile is a 409. */
      expected_assignee?: string | null;
    },
  ) {
    return this.http.patch<Incident>(`/api/incidents/${id}`, patch);
  }

  /** Close a case with a verdict and summary. `expectedStatus` is the status
   *  shown when the dialog opened: a change meanwhile is a 409. */
  closeIncident(id: string, verdict: AlertVerdict, summary: string | null, expectedStatus: IncidentStatus) {
    return this.http.patch<Incident>(
      `/api/incidents/${id}`, { status: 'closed', verdict, summary, expected_status: expectedStatus },
    );
  }

  addIncidentNote(id: string, text: string) {
    // The server sets the author from the session; the client never sends it.
    return this.http.post<IncidentNote>(`/api/incidents/${id}/notes`, { text });
  }

  updateIncidentTasks(id: string, completed_tasks: number[]) {
    return this.http.patch<{ completed_tasks: number[] }>(`/api/incidents/${id}/tasks`, { completed_tasks });
  }

  getIpCase(ip: string) {
    return this.http.get<{ case_id: string | null }>(`/api/ip/${ip}/case`);
  }

  runHunt(query: HuntQuery) {
    const params = Object.fromEntries(
      Object.entries(query).filter(([, v]) => v !== undefined && v !== '' && v !== null)
    ) as Record<string, string>;
    return this.http.get<{ results: HuntResult[]; total: number }>('/api/hunt', { params });
  }

  getSavedHunts() {
    return this.http.get<SavedHunt[]>('/api/hunts');
  }

  saveHunt(name: string, query: HuntQuery, result_count: number) {
    return this.http.post<SavedHunt>('/api/hunts', { name, query, result_count });
  }

  deleteHunt(id: string) {
    return this.http.delete<{ ok: boolean }>(`/api/hunts/${id}`);
  }

  createCaseFromIp(ip: string) {
    return this.http.post<Incident & { existing: boolean }>('/api/incidents/from-ip', { ip });
  }

  getRules() {
    return this.http.get<DetectionRule[]>('/api/rules');
  }

  createRule(rule: Partial<DetectionRule>) {
    return this.http.post<DetectionRule>('/api/rules', rule);
  }

  updateRule(id: string, patch: Partial<DetectionRule>) {
    return this.http.patch<DetectionRule>(`/api/rules/${id}`, patch);
  }

  deleteRule(id: string) {
    return this.http.delete<{ ok: boolean }>(`/api/rules/${id}`);
  }

  /** Active alerts; with includeDismissed, dismissed alerts too. */
  fetchAlerts(opts: { includeDismissed?: boolean } = {}) {
    return opts.includeDismissed
      ? this.http.get<ThreatAlert[]>('/api/alerts', { params: { include_dismissed: 'true' } })
      : this.http.get<ThreatAlert[]>('/api/alerts');
  }

  fetchAlertSummary() {
    return this.http.get<AlertSummaryMetrics>('/api/alerts/summary');
  }

  /** Take: the caller becomes the owner. "acknowledged" is the API value.
   *  `expectedOwner` is the owner the UI shows (null: unowned); the server
   *  answers 409 when it has changed. */
  takeAlert(id: string, expectedOwner: string | null) {
    return this.http.patch<ThreatAlert>(`/api/alerts/${id}`, { status: 'acknowledged', expected_owner: expectedOwner });
  }

  /** Close: "dismissed" is the API value. The UI always sends a verdict and
   *  the owner it shows, as for Take. */
  closeAlert(id: string, verdict: AlertVerdict, summary: string | null, expectedOwner: string | null) {
    return this.http.patch<ThreatAlert>(
      `/api/alerts/${id}`, { status: 'dismissed', verdict, summary, expected_owner: expectedOwner },
    );
  }

  createCaseFromAlert(id: string) {
    return this.http.post<Incident & { existing: boolean }>(`/api/alerts/${id}/case`, {});
  }
}
