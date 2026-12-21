import { Injectable, inject } from '@angular/core';
import { HttpRequest } from '@angular/common/http';
import { ThreatStoreService } from './threat-store.service';
import { AuthService } from './auth';
import {
  Decision,
  canChangeAlert,
  canPatchAlert,
  checkAlertPatchBody,
  checkIncidentPatchBody,
  checkRuleBody,
  canManageConfiguration,
  DENY_REASONS,
  canCreateUser,
  canDeleteHunt,
  canDeleteUser,
  canUpdateUser,
  canPatchIncident,
  canWorkOnIncident,
} from '../auth/permissions';
import {
  AlertVerdict,
  AttackType,
  Incident,
  IncidentNote,
  SavedHunt,
  ThreatAlert,
  ThreatLevel,
  UserSummary,
  reopenNote,
} from '../../shared/models/threat.models';

/** Result of simulating a write: the fake response body, or null if not handled. */
export type SimResult = { body: unknown } | null;

type Json = Record<string, unknown>;

const ATTACK_TYPES: readonly AttackType[] = [
  'SQLi', 'DDoS', 'BruteForce', 'PortScan', 'Malware', 'RepeatedIP', 'Escalation',
];

/** Kept copies of alerts taken here: the server's MAX_TAKEN_ALERTS. */
export const MAX_KEPT_TAKEN = 100;
/** Kept copies of alerts closed here. The one closed longest ago goes first. */
export const MAX_KEPT_CLOSED = 100;
/** New and closed alerts shown together: the server's MAX_UNTAKEN_ALERTS. */
export const MAX_UNTAKEN = 100;

const createdMs = (a: ThreatAlert) => Date.parse(a.created_at) || 0;
const closedMs = (a: ThreatAlert) => Date.parse(a.closed_at ?? '') || 0;
/** The server's eviction order for new and closed alerts
 *  (store._untaken_age_key): a closed alert by its close time. */
const untakenAgeMs = (a: ThreatAlert) =>
  a.status === 'dismissed' && a.closed_at ? closedMs(a) : createdMs(a);

/**
 * Public demo: simulates alert, incident and IP actions in the browser and
 * overlays them on later GETs (reset on reload). `authorize` applies the
 * same permission matrix as the server. UX only: the server rejects every
 * demo write regardless.
 */
@Injectable({ providedIn: 'root' })
export class DemoSimulatorService {
  private store = inject(ThreatStoreService);
  private auth  = inject(AuthService);
  private seq = 0;

  // Last server copy of each item, so PATCH can return a full object.
  private seenAlerts    = new Map<string, ThreatAlert>();
  private seenIncidents = new Map<string, Incident>();
  private seenUsers     = new Map<string, UserSummary>();
  private seenHunts     = new Map<string, SavedHunt>();

  // Local overlay.
  private blocked        = new Map<string, boolean>();
  private alertPatches   = new Map<string, Partial<ThreatAlert>>();
  // Full copies of alerts taken or closed here. The server never sees these
  // writes and ages the alerts out like untaken ones, so the copies are
  // merged into every alerts read until the page reloads.
  private keptAlerts     = new Map<string, ThreatAlert>();
  // Alerts closed here whose kept copy was evicted while the server still
  // returns them (as new): hidden, as the server would have removed them.
  // An id leaves the set once the server stops returning it.
  private droppedClosed  = new Set<string>();
  private incCreated: Incident[] = [];
  private incPatches     = new Map<string, Partial<Incident>>();
  private incNotes       = new Map<string, IncidentNote[]>();
  private ipCases        = new Map<string, string>();

  // ── Permissions ───────────────────────────────────────────

  /** Would the real server allow this write for the current user? */
  authorize(req: HttpRequest<unknown>, path: string): Decision {
    const user = this.auth.currentUser();
    const m = req.method;
    const body = (req.body ?? {}) as Json;
    let p: RegExpMatchArray | null;

    if (/^\/api\/(rules(\/[^/]+)?|behavioral\/settings)$/.test(path) && m !== 'GET') {
      const decision = canManageConfiguration(user);
      // As on the server: require_admin (403) first, then the body (422).
      if (decision.allowed && /^\/api\/rules(\/[^/]+)?$/.test(path) && body && typeof body === 'object') {
        return checkRuleBody(body as Record<string, unknown>);
      }
      return decision;
    }
    if (path === '/api/users' && m === 'POST') return canCreateUser(user, body);
    if ((p = path.match(/^\/api\/users\/([^/]+)$/))) {
      const target = this.seenUsers.get(decodeURIComponent(p[1]));
      if (m === 'DELETE') return canDeleteUser(user, target);
      if (m === 'PATCH') return canUpdateUser(user, target, body);
    }
    if ((p = path.match(/^\/api\/hunts\/([^/]+)$/)) && m === 'DELETE') {
      const hunt = this.seenHunts.get(decodeURIComponent(p[1]));
      if (hunt) return canDeleteHunt(user, hunt);
    }
    if ((p = path.match(/^\/api\/alerts\/([^/]+)$/)) && m === 'PATCH') {
      // The server validates the body (422) before the route checks the
      // caller and the alert (403, 409).
      const shape = checkAlertPatchBody(body);
      if (!shape.allowed) return shape;
      const alert = this.currentAlert(p[1]);
      if (alert) {
        const decision = canPatchAlert(user, alert, body);
        if (!decision.allowed) return decision;
        // The server's cap: a new take with MAX_KEPT_TAKEN already taken is
        // refused (409); a takeover of a taken alert does not add one.
        if (body['status'] === 'acknowledged' && alert.status !== 'acknowledged'
            && this.takenCount() >= MAX_KEPT_TAKEN) {
          return { allowed: false, reason: DENY_REASONS.investigationFull, status: 409 };
        }
        return decision;
      }
    }
    if ((p = path.match(/^\/api\/alerts\/([^/]+)\/case$/)) && m === 'POST') {
      // Same rule as Take and Close (backend: check_alert_work).
      const alert = this.currentAlert(p[1]);
      if (alert) return canChangeAlert(user, alert);
    }
    if ((p = path.match(/^\/api\/incidents\/([^/]+)\/(notes|tasks)$/))) {
      const inc = this.currentIncident(p[1]);
      if (inc) return canWorkOnIncident(user, inc);
    } else if ((p = path.match(/^\/api\/incidents\/([^/]+)$/)) && m === 'PATCH') {
      // The server validates the body (422) before it looks the case up
      // and checks the caller (403) and the case's state and assignee (409).
      const shape = checkIncidentPatchBody(body);
      if (!shape.allowed) return shape;
      const inc = this.currentIncident(p[1]);
      if (inc) return canPatchIncident(user, inc, body as Parameters<typeof canPatchIncident>[2]);
    }
    return { allowed: true };
  }

  // ── Writes ────────────────────────────────────────────────

  simulate(req: HttpRequest<unknown>, path: string): SimResult {
    const m = req.method;
    const body = (req.body ?? {}) as Json;
    let p: RegExpMatchArray | null;

    if ((p = path.match(/^\/api\/ip\/([^/]+)\/block$/)) && (m === 'POST' || m === 'DELETE')) {
      const ip = decodeURIComponent(p[1]);
      this.blocked.set(ip, m === 'POST');
      return { body: { blocked: m === 'POST', ip } };
    }

    if ((p = path.match(/^\/api\/alerts\/([^/]+)$/)) && m === 'PATCH') {
      // Same effect as the server: close (dismissed) stores the verdict, the
      // trimmed summary, who closed it and when; take makes the current
      // user the owner (taking your own again changes nothing) and keeps the
      // first take time in acknowledged_at.
      const id = p[1];
      const current = this.currentAlert(id);
      const me = this.auth.currentUser()?.username ?? null;
      let patch: Partial<ThreatAlert> = {};
      if (body['status'] === 'dismissed') {
        const summary = typeof body['summary'] === 'string' ? body['summary'].trim() : '';
        patch = {
          status: 'dismissed',
          verdict: (body['verdict'] as AlertVerdict | null | undefined) ?? null,
          summary: summary || null,
          closed_by: me,
          closed_at: this.now(),
        };
      } else if ((current?.owner ?? null) !== me) {
        const now = this.now();
        patch = { status: 'acknowledged', owner: me, taken_at: now, acknowledged_at: current?.acknowledged_at ?? now };
      }
      this.alertPatches.set(id, { ...this.alertPatches.get(id), ...patch });
      const updated = this.currentAlert(id);
      if (updated) this.keepAlert(updated);
      return { body: updated ?? { id, ...this.alertPatches.get(id) } };
    }

    if ((p = path.match(/^\/api\/alerts\/([^/]+)\/case$/)) && m === 'POST') {
      const alert = this.seenAlerts.get(p[1]) ?? this.store.alerts().find(a => a.id === p![1]);
      const ip = alert?.ip ?? null;
      return { body: this.openCase(ip, alert?.severity, alert?.type, `Alert: ${alert?.message ?? p[1]}`) };
    }

    if (path === '/api/incidents/from-ip' && m === 'POST') {
      const ip = String(body['ip'] ?? 'unknown');
      return { body: this.openCase(ip) };
    }

    if ((p = path.match(/^\/api\/incidents\/([^/]+)\/notes$/)) && m === 'POST') {
      const note: IncidentNote = {
        author: this.auth.currentUser()?.username ?? 'unknown',
        text: String(body['text'] ?? ''),
        at: this.now(),
      };
      this.incNotes.set(p[1], [...(this.incNotes.get(p[1]) ?? []), note]);
      return { body: note };
    }

    if ((p = path.match(/^\/api\/incidents\/([^/]+)\/tasks$/)) && m === 'PATCH') {
      const completed = Array.isArray(body['completed_tasks'])
        ? (body['completed_tasks'] as unknown[]).filter((n): n is number => typeof n === 'number')
        : [];
      this.patchIncident(p[1], { completed_tasks: completed });
      return { body: { completed_tasks: completed } };
    }

    if ((p = path.match(/^\/api\/incidents\/([^/]+)$/)) && m === 'PATCH') {
      // Same effect as the server: a close stores the verdict, the trimmed
      // summary, who closed it and when; a reopen clears them and keeps the
      // previous closure as a note by the current user.
      const id = p[1];
      const before = this.currentIncident(id);
      const me = this.auth.currentUser()?.username ?? null;
      const patch: Partial<Incident> = {};
      if (typeof body['status'] === 'string') patch.status = body['status'] as Incident['status'];
      if ('assigned_to' in body) patch.assigned_to = (body['assigned_to'] as string | null) ?? null;
      if (patch.status === 'closed') {
        const summary = typeof body['summary'] === 'string' ? body['summary'].trim() : '';
        Object.assign(patch, {
          verdict: (body['verdict'] as AlertVerdict | null | undefined) ?? null,
          summary: summary || null,
          closed_by: me,
          closed_at: this.now(),
        });
      } else if (patch.status !== undefined && before?.status === 'closed') {
        Object.assign(patch, { verdict: null, summary: null, closed_by: null, closed_at: null });
        const text = reopenNote(before);
        if (text) {
          const note: IncidentNote = { author: me ?? 'unknown', text, at: this.now() };
          this.incNotes.set(id, [...(this.incNotes.get(id) ?? []), note]);
        }
      }
      return { body: this.patchIncident(id, patch) };
    }

    return null;
  }

  // ── Reads: apply the local overlay to server data ─────────

  /** includeDismissed: the request asked for dismissed alerts too
   *  (include_dismissed=true), so alerts dismissed here are kept, marked. */
  overlay(path: string, body: unknown, includeDismissed = false): unknown {
    let p: RegExpMatchArray | null;

    if (path === '/api/alerts' && Array.isArray(body)) {
      (body as ThreatAlert[]).forEach(a => this.seenAlerts.set(a.id, a));
      const alerts = this.withKeptAlerts(body as ThreatAlert[]);
      return includeDismissed ? alerts : alerts.filter(a => a.status !== 'dismissed');
    }

    if (path === '/api/users' && Array.isArray(body)) {
      (body as UserSummary[]).forEach(u => this.seenUsers.set(u.username, u));
      return body;
    }

    if (path === '/api/hunts' && Array.isArray(body)) {
      (body as SavedHunt[]).forEach(h => this.seenHunts.set(h.id, h));
      return body;
    }

    if (path === '/api/incidents' && Array.isArray(body)) {
      (body as Incident[]).forEach(i => this.seenIncidents.set(i.id, i));
      return [...this.incCreated, ...(body as Incident[])].map(i => this.withIncidentOverlay(i));
    }

    if ((p = path.match(/^\/api\/ip\/([^/]+)\/block$/)) && body && typeof body === 'object') {
      const ip = decodeURIComponent(p[1]);
      return this.blocked.has(ip) ? { ...(body as Json), blocked: this.blocked.get(ip) } : body;
    }

    if ((p = path.match(/^\/api\/ip\/([^/]+)\/case$/)) && body && typeof body === 'object') {
      const caseId = this.ipCases.get(decodeURIComponent(p[1]));
      return caseId ? { case_id: caseId } : body;
    }

    return body;
  }

  /** The alerts summary as the tabs see it: Active Threats, Critical
   *  Alerts, Top Attack and Avg time to take recomputed, as the server
   *  does (routers/alerts.get_alerts_summary), from the overlaid list.
   *  `serverAlerts` is the server's list with include_dismissed. Blocked
   *  IPs is left to the server. */
  overlaySummary(summary: unknown, serverAlerts: unknown): unknown {
    if (!summary || typeof summary !== 'object' || !Array.isArray(serverAlerts)) return summary;
    const all = this.overlay('/api/alerts', serverAlerts, true) as ThreatAlert[];
    const active = all.filter(a => a.status !== 'dismissed');

    // Minutes from creation to the first take; null when none was taken.
    const deltas = all
      .filter(a => a.acknowledged_at)
      .map(a => (Date.parse(a.acknowledged_at!) - Date.parse(a.created_at)) / 60_000)
      .filter(d => Number.isFinite(d));
    const mttr = deltas.length ? Math.round(deltas.reduce((s, d) => s + d, 0) / deltas.length * 10) / 10 : null;

    // The most common type; on a tie the first seen, like Counter.most_common.
    const typeCounts = new Map<string, number>();
    for (const a of active) typeCounts.set(a.type, (typeCounts.get(a.type) ?? 0) + 1);
    let top = 'None';
    let topCount = 0;
    for (const [type, n] of typeCounts) if (n > topCount) { top = type; topCount = n; }

    return {
      ...(summary as Json),
      active_threats: active.length,
      critical_alerts: active.filter(a => a.severity === 'critical').length,
      mttr_min: mttr,
      top_attack_type: top,
    };
  }

  // ── Helpers ───────────────────────────────────────────────

  private openCase(
    ip: string | null,
    severity?: ThreatLevel,
    type?: string,
    title?: string,
  ): Incident & { existing: boolean } {
    const existingId = ip ? this.ipCases.get(ip) : undefined;
    const existing = existingId ? this.incCreated.find(i => i.id === existingId) : undefined;
    if (existing) return { ...this.withIncidentOverlay(existing), existing: true };

    const events = ip ? this.store.events().filter(e => e.ip === ip) : [];
    const latest = events[0];
    const attack: AttackType =
      (ATTACK_TYPES as readonly string[]).includes(type ?? '') ? (type as AttackType)
      : latest?.attack_type ?? 'PortScan';
    const now = this.now();

    const incident: Incident = {
      id: `INC-DEMO-${++this.seq}`,
      title: title ?? `Suspicious activity from ${ip}`,
      severity: severity ?? latest?.threat_level ?? 'medium',
      status: 'open',
      attack_type: attack,
      source_ip: ip ?? undefined,
      source_region: latest?.region ?? 'US',
      event_count: events.length,
      assigned_to: this.auth.currentUser()?.username ?? null,  // creator, like the server
      created_at: now,
      updated_at: now,
      mitre_tags: [],
      notes: [],
      completed_tasks: [],
    };
    this.incCreated.unshift(incident);
    if (ip) this.ipCases.set(ip, incident.id);
    return { ...incident, existing: false };
  }

  /** The alert as the user sees it: the kept copy, or the last server copy
   *  plus local changes. */
  private currentAlert(id: string): ThreatAlert | undefined {
    const base = this.keptAlerts.get(id) ?? this.seenAlerts.get(id) ?? this.store.alerts().find(a => a.id === id);
    return base ? { ...base, ...this.alertPatches.get(id) } : undefined;
  }

  /** Alerts taken as the user sees them: kept copies and server copies,
   *  each once. */
  private takenCount(): number {
    const ids = new Set([...this.seenAlerts.keys(), ...this.keptAlerts.keys()]);
    let n = 0;
    for (const id of ids) if (this.currentAlert(id)?.status === 'acknowledged') n++;
    return n;
  }

  /** Store the alert's full copy, then trim to the caps: past
   *  MAX_KEPT_TAKEN the oldest-created taken alert goes (as the server,
   *  never the one just taken); past MAX_KEPT_CLOSED the one closed longest
   *  ago goes. A dropped copy takes its local changes with it, so a dropped
   *  taken alert the server still returns shows as new again, and a
   *  dropped closed alert is hidden (dropClosed). */
  private keepAlert(alert: ThreatAlert): void {
    this.keptAlerts.set(alert.id, alert);
    const kept = [...this.keptAlerts.values()];
    const taken = kept.filter(a => a.status === 'acknowledged' && a.id !== alert.id)
      .sort((a, b) => createdMs(a) - createdMs(b));
    const closed = kept.filter(a => a.status === 'dismissed')
      .sort((a, b) => closedMs(a) - closedMs(b));
    const takenTotal = taken.length + (alert.status === 'acknowledged' ? 1 : 0);
    taken.slice(0, Math.max(0, takenTotal - MAX_KEPT_TAKEN)).forEach(a => this.dropKept(a.id));
    closed.slice(0, Math.max(0, closed.length - MAX_KEPT_CLOSED)).forEach(a => this.dropClosed(a.id));
  }

  /** Forget a kept copy and its local changes, so the cap really holds. */
  private dropKept(id: string): void {
    this.keptAlerts.delete(id);
    this.alertPatches.delete(id);
  }

  /** A closed alert evicted: gone from every list, like on the server. */
  private dropClosed(id: string): void {
    this.dropKept(id);
    this.droppedClosed.add(id);
  }

  /** The server list with local changes, each kept copy in place of the
   *  server's (never twice), and kept alerts the server no longer returns
   *  put back by creation time, newest first, as the server orders them.
   *  The server's own order is left as it is. Then the server's shared cap:
   *  past MAX_UNTAKEN new and closed alerts, the oldest by untakenAgeMs go
   *  (a closed copy for good, a server alert only from this list). */
  private withKeptAlerts(server: ThreatAlert[]): ThreatAlert[] {
    const onServer = new Set(server.map(a => a.id));
    for (const id of this.droppedClosed) if (!onServer.has(id)) this.droppedClosed.delete(id);
    const missing = [...this.keptAlerts.values()]
      .filter(a => !onServer.has(a.id))
      .sort((a, b) => createdMs(b) - createdMs(a));
    const out: ThreatAlert[] = [];
    let i = 0;
    for (const a of server) {
      while (i < missing.length && createdMs(missing[i]) > createdMs(a)) out.push(missing[i++]);
      if (this.droppedClosed.has(a.id)) continue;
      out.push(this.keptAlerts.get(a.id) ?? { ...a, ...this.alertPatches.get(a.id) });
    }
    return this.withinUntakenCap(out.concat(missing.slice(i)));
  }

  private withinUntakenCap(list: ThreatAlert[]): ThreatAlert[] {
    // Oldest first; on a tie the one further down the list (as the server).
    const untaken = list
      .map((a, index) => ({ a, index }))
      .filter(({ a }) => a.status !== 'acknowledged')
      .sort((x, y) => untakenAgeMs(x.a) - untakenAgeMs(y.a) || y.index - x.index);
    const over = untaken.length - MAX_UNTAKEN;
    if (over <= 0) return list;
    const evicted = new Set(untaken.slice(0, over).map(({ a }) => a.id));
    for (const id of evicted) {
      if (this.keptAlerts.get(id)?.status === 'dismissed') this.dropClosed(id);
    }
    return list.filter(a => !evicted.has(a.id));
  }

  /** The incident as the UI currently sees it (server copy + local overlay). */
  private currentIncident(id: string): Incident | undefined {
    const base = this.incCreated.find(i => i.id === id) ?? this.seenIncidents.get(id);
    return base ? this.withIncidentOverlay(base) : undefined;
  }

  private patchIncident(id: string, patch: Partial<Incident>): Incident {
    const merged = { ...this.incPatches.get(id), ...patch, updated_at: this.now() };
    this.incPatches.set(id, merged);
    const base = this.incCreated.find(i => i.id === id) ?? this.seenIncidents.get(id);
    return this.withIncidentOverlay({ ...(base as Incident), id });
  }

  private withIncidentOverlay(i: Incident): Incident {
    const notes = this.incNotes.get(i.id);
    return {
      ...i,
      ...this.incPatches.get(i.id),
      notes: notes ? [...(i.notes ?? []), ...notes] : i.notes,
    };
  }

  private now(): string {
    return new Date().toISOString();
  }
}
