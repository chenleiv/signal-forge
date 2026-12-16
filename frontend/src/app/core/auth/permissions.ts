import {
  ALERT_SUMMARY_MAX,
  ALERT_VERDICTS,
  Incident,
  SavedHunt,
  ThreatAlert,
  UserRole,
  UserSummary,
} from '../../shared/models/threat.models';

/**
 * Client-side mirror of backend/authz.py, used by the UI and the demo
 * simulator. Reasons are the server's exact messages. UX only: the server
 * re-checks everything.
 */

export type CurrentUser = UserSummary;

/** A denial is a 403 unless `status` says otherwise (409: a state conflict;
 *  422: an invalid body, the demo's mirror of the server's validation). */
export type Decision = { allowed: true } | { allowed: false; reason: string; status?: 409 | 422 };

export const DENY_REASONS = {
  notAuthenticated: 'Not authenticated',
  work: 'Only the assignee, a manager or an admin can change this incident',
  assign: 'Analysts can only take unassigned incidents for themselves',
  admin: 'Admin role required',
  managerResetOnly: "Managers can only reset analysts' passwords",
  adminRoleFixed: 'There is exactly one admin: the admin role cannot be granted or removed',
  adminUndeletable: 'The admin account cannot be deleted',
  ownPasswordInSettings: 'Change your own password in Settings (it asks for your current password)',
  huntOwner: "Only the hunt's creator or an admin can delete this hunt",
  alertOwner: "Only the alert's owner, a manager or an admin can change this alert",
  alertClosed: 'This alert is closed',
  alertOwnerChanged: "This alert's owner changed since you loaded it",
  /** backend: authz.INVESTIGATION_FULL (store.MAX_TAKEN_ALERTS taken). */
  investigationFull: '100 alerts are under investigation; close some before taking more',
  /** backend: authz.CASE_CLOSED and authz.CASE_STATUS_CHANGED. */
  caseClosed: 'This case is already closed',
  caseStatusChanged: "This case's status changed since you loaded it",
  /** backend: authz.CASE_ASSIGNEE_CHANGED. */
  caseAssigneeChanged: "This case's assignee changed since you loaded it",
} as const;

/** Roles that work on and assign any incident (backend: INCIDENT_LEADS). */
const INCIDENT_LEADS: readonly UserRole[] = ['admin', 'manager'];
const isLead = (user: CurrentUser) => INCIDENT_LEADS.includes(user.role);

const ALLOW: Decision = { allowed: true };
const deny = (reason: string): Decision => ({ allowed: false, reason });

type IncidentRef = Pick<Incident, 'assigned_to'>;

/** Status, notes and tasks: the assignee, a manager or an admin. */
export function canWorkOnIncident(user: CurrentUser | null, incident: IncidentRef): Decision {
  if (!user) return deny(DENY_REASONS.notAuthenticated);
  if (isLead(user) || incident.assigned_to === user.username) return ALLOW;
  return deny(DENY_REASONS.work);
}

/**
 * Managers and admins assign anyone (or no one). Analysts only take an
 * unassigned incident for themselves, or release their own. An unchanged
 * assignee is a no-op and always allowed.
 */
export function canAssign(
  user: CurrentUser | null,
  incident: IncidentRef,
  newAssignee: string | null,
): Decision {
  if (!user) return deny(DENY_REASONS.notAuthenticated);
  if (newAssignee === incident.assigned_to) return ALLOW;
  if (isLead(user)) return ALLOW;
  if (incident.assigned_to === null && newAssignee === user.username) return ALLOW;
  if (incident.assigned_to === user.username && newAssignee === null) return ALLOW;
  return deny(DENY_REASONS.assign);
}

type AssignableRef = IncidentRef & Partial<Pick<Incident, 'status'>>;

/** Analysts may not take or release a closed case (409 on the server);
 *  managers and admins may still reassign it. */
const closedForAnalyst = (user: CurrentUser, incident: AssignableRef): Decision | null =>
  !isLead(user) && incident.status === 'closed'
    ? { allowed: false, reason: DENY_REASONS.caseClosed, status: 409 }
    : null;

/** The "Take" action: an unassigned incident, taken by the caller. */
export function canTakeIncident(user: CurrentUser | null, incident: AssignableRef): Decision {
  if (!user) return deny(DENY_REASONS.notAuthenticated);
  if (incident.assigned_to !== null) return deny(DENY_REASONS.assign);
  const d = canAssign(user, incident, user.username);
  return d.allowed ? closedForAnalyst(user, incident) ?? ALLOW : d;
}

/** "Take over": a manager or an admin takes a case someone else holds. */
export function canTakeOverIncident(user: CurrentUser | null, incident: AssignableRef): Decision {
  if (!user) return deny(DENY_REASONS.notAuthenticated);
  if (incident.assigned_to === null || incident.assigned_to === user.username) return deny(DENY_REASONS.assign);
  return canAssign(user, incident, user.username);
}

/** "Release": the assignee (an analyst only while the case is open), a
 *  manager or an admin makes the case unassigned. */
export function canReleaseIncident(user: CurrentUser | null, incident: AssignableRef): Decision {
  if (!user) return deny(DENY_REASONS.notAuthenticated);
  if (incident.assigned_to === null) return deny(DENY_REASONS.assign);
  const d = canAssign(user, incident, null);
  return d.allowed ? closedForAnalyst(user, incident) ?? ALLOW : d;
}

/** Choosing any assignee from the dropdown (reassign / unassign). */
export function canReassign(user: CurrentUser | null): Decision {
  if (!user) return deny(DENY_REASONS.notAuthenticated);
  return isLead(user) ? ALLOW : deny(DENY_REASONS.assign);
}

/**
 * A PATCH /api/incidents/{id} body, checked like the server does: every
 * field against the incident's CURRENT state; any denial denies the request.
 * After the 403 checks, the conflicts (409), in the server's order: an
 * `expected_status` that is not the case's status, an `expected_assignee`
 * (null: unassigned) that is not the case's assignee, closing a case that is
 * already closed, and an analyst taking or releasing a closed case. The
 * status checks need the case's status; without it they are not checked.
 */
export function canPatchIncident(
  user: CurrentUser | null,
  incident: AssignableRef,
  patch: { status?: unknown; assigned_to?: string | null; expected_status?: unknown; expected_assignee?: unknown },
): Decision {
  if ('status' in patch) {
    const d = canWorkOnIncident(user, incident);
    if (!d.allowed) return d;
  }
  if ('assigned_to' in patch) {
    const d = canAssign(user, incident, patch.assigned_to ?? null);
    if (!d.allowed) return d;
  }
  if (!user) return deny(DENY_REASONS.notAuthenticated);
  const expected = patch.expected_status;
  if (incident.status !== undefined && expected !== undefined && expected !== null && expected !== incident.status) {
    return { allowed: false, reason: DENY_REASONS.caseStatusChanged, status: 409 };
  }
  if ('expected_assignee' in patch && patch.expected_assignee !== incident.assigned_to) {
    return { allowed: false, reason: DENY_REASONS.caseAssigneeChanged, status: 409 };
  }
  if (patch.status === 'closed' && incident.status === 'closed') {
    return { allowed: false, reason: DENY_REASONS.caseClosed, status: 409 };
  }
  const reassigns = 'assigned_to' in patch && (patch.assigned_to ?? null) !== incident.assigned_to;
  if (reassigns) {
    // Closed before or after this request: no release and close in one request.
    const closed = closedForAnalyst(user, patch.status === 'closed' ? { ...incident, status: 'closed' } : incident);
    if (closed) return closed;
  }
  return ALLOW;
}

const INCIDENT_STATUSES: readonly unknown[] = ['open', 'investigating', 'contained', 'closed'];

/**
 * The shape of a PATCH /api/incidents/{id} body (backend: schemas.IncidentPatch):
 * a verdict and a summary only with status closed, a known verdict, a
 * summary within the alert rules, and a known expected_status. A denial
 * here is a 422, answered before the incident is looked up, as on the server.
 */
export function checkIncidentPatchBody(body: Record<string, unknown>): Decision {
  const invalid = (reason: string): Decision => ({ allowed: false, reason, status: 422 });
  const { status, verdict, summary } = body;
  const hasVerdict = verdict !== undefined && verdict !== null;
  const hasSummary = summary !== undefined && summary !== null;
  if (hasVerdict && !(ALERT_VERDICTS as readonly unknown[]).includes(verdict)) {
    return invalid('verdict must be one of: true_positive, false_positive, benign');
  }
  if (hasSummary) {
    if (typeof summary !== 'string') return invalid('summary must be a string');
    if (summaryLength(summary) > ALERT_SUMMARY_RAW_MAX) {
      return invalid(`String should have at most ${ALERT_SUMMARY_RAW_MAX} characters`);
    }
  }
  if ('expected_status' in body && !INCIDENT_STATUSES.includes(body['expected_status'])) {
    return invalid('expected_status must be one of: open, investigating, contained, closed');
  }
  if ('expected_assignee' in body) {
    const expected = body['expected_assignee'];
    if (expected !== null && typeof expected !== 'string') return invalid('expected_assignee must be a string or null');
    if (typeof expected === 'string' && summaryLength(expected) > EXPECTED_OWNER_MAX) {
      return invalid(`String should have at most ${EXPECTED_OWNER_MAX} characters`);
    }
  }
  if (status !== 'closed' && (hasVerdict || hasSummary)) {
    return invalid('verdict and summary are allowed only with status closed');
  }
  if (hasSummary) {
    const problem = alertSummaryProblem((summary as string).trim());
    if (problem) return invalid(problem);
  }
  return ALLOW;
}

/** Creating users, changing roles, deleting users: admin only. */
export function canManageUsers(user: CurrentUser | null): Decision {
  if (!user) return deny(DENY_REASONS.notAuthenticated);
  return user.role === 'admin' ? ALLOW : deny(DENY_REASONS.admin);
}

/** POST /api/users: admin only, and never as an admin (single admin). */
export function canCreateUser(user: CurrentUser | null, body: { role?: unknown }): Decision {
  const d = canManageUsers(user);
  if (!d.allowed) return d;
  return body.role === 'admin' ? deny(DENY_REASONS.adminRoleFixed) : ALLOW;
}

/** DELETE /api/users/{username}: admin only, and never the admin account. */
export function canDeleteUser(user: CurrentUser | null, target: Pick<UserSummary, 'role'> | undefined): Decision {
  const d = canManageUsers(user);
  if (!d.allowed) return d;
  return target?.role === 'admin' ? deny(DENY_REASONS.adminUndeletable) : ALLOW;
}

/** The Users screen: admins manage everyone; managers reset analysts' passwords. */
export function canOpenUserAdmin(user: CurrentUser | null): Decision {
  if (!user) return deny(DENY_REASONS.notAuthenticated);
  return isLead(user) ? ALLOW : deny(DENY_REASONS.admin);
}

/**
 * PATCH /api/users/{username} (backend: check_user_update). Admins change
 * role/password of anyone; a manager may only reset an analyst's password,
 * with nothing else in the request. An unknown target is refused to managers.
 * Single admin: the admin role is never granted or removed, by anyone.
 * Nobody resets their OWN password here (no current password is asked).
 */
export function canUpdateUser(
  user: CurrentUser | null,
  target: Pick<UserSummary, 'role' | 'username'> | undefined,
  body: object,
): Decision {
  if (!user) return deny(DENY_REASONS.notAuthenticated);
  if (!isLead(user)) return deny(DENY_REASONS.admin);
  // Your own password: only in Settings, which asks for the current one.
  if (target?.username === user.username && 'password' in body) return deny(DENY_REASONS.ownPasswordInSettings);
  if (user.role === 'admin') {
    const newRole = (body as { role?: unknown }).role;
    const changesRole = newRole !== undefined && target !== undefined && newRole !== target.role;
    if (changesRole && (newRole === 'admin' || target.role === 'admin')) return deny(DENY_REASONS.adminRoleFixed);
    return ALLOW;
  }
  const keys = Object.keys(body);
  const passwordOnly = keys.length === 1 && keys[0] === 'password';
  return passwordOnly && target?.role === 'analyst' ? ALLOW : deny(DENY_REASONS.managerResetOnly);
}

/**
 * DELETE /api/hunts/{id} (backend: can_delete_hunt): the creator or the
 * admin. A hunt with no recorded creator: the admin only. Managers have no
 * extra rights over other users' hunts.
 */
export function canDeleteHunt(user: CurrentUser | null, hunt: Pick<SavedHunt, 'created_by'>): Decision {
  if (!user) return deny(DENY_REASONS.notAuthenticated);
  if (user.role === 'admin') return ALLOW;
  const creator = hunt.created_by ?? null;
  return creator !== null && creator === user.username ? ALLOW : deny(DENY_REASONS.huntOwner);
}

/**
 * PATCH /api/alerts/{id}, take or close (backend: check_alert_patch). A
 * dismissed alert is closed (409). An alert nobody owns, or the caller's
 * own: anyone. Someone else's: only a manager or an admin.
 */
export function canChangeAlert(user: CurrentUser | null, alert: Pick<ThreatAlert, 'status' | 'owner'>): Decision {
  if (!user) return deny(DENY_REASONS.notAuthenticated);
  if (alert.status === 'dismissed') return { allowed: false, reason: DENY_REASONS.alertClosed, status: 409 };
  const owner = alert.owner ?? null;
  if (owner === null || owner === user.username || isLead(user)) return ALLOW;
  return deny(DENY_REASONS.alertOwner);
}

/**
 * PATCH /api/alerts/{id} with its body (backend: check_alert_patch):
 * canChangeAlert first, so a refused analyst still gets 403. Then, when the
 * body names `expected_owner` (null: unowned) and the alert's owner differs,
 * 409. A body without the field is not checked for the owner.
 */
export function canPatchAlert(
  user: CurrentUser | null,
  alert: Pick<ThreatAlert, 'status' | 'owner'>,
  body: Record<string, unknown>,
): Decision {
  const decision = canChangeAlert(user, alert);
  if (!decision.allowed) return decision;
  if ('expected_owner' in body && body['expected_owner'] !== (alert.owner ?? null)) {
    return { allowed: false, reason: DENY_REASONS.alertOwnerChanged, status: 409 };
  }
  return ALLOW;
}

const ALERT_SUMMARY_RAW_MAX = 1000;
/** backend: schemas.MAX_SHORT, the limit on AlertPatch.expected_owner and
 *  IncidentPatch.expected_assignee. */
const EXPECTED_OWNER_MAX = 64;
/** Control (Cc), format (Cf) and line or paragraph separator (Zl, Zp)
 *  characters, except the zero width joiner that joins emoji sequences
 *  (backend: schemas._forbidden_in_summary). */
const FORBIDDEN_SUMMARY_CHAR = /^[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]$/u;
const ZERO_WIDTH_JOINER = '\u200d';
const isForbiddenInSummary = (ch: string): boolean => ch !== ZERO_WIDTH_JOINER && FORBIDDEN_SUMMARY_CHAR.test(ch);

/** Characters as the server counts them: code points, not UTF-16 units. */
export const summaryLength = (text: string): number => [...text].length;

/** Why a close summary (already trimmed) is refused, or null. */
export function alertSummaryProblem(summary: string): string | null {
  if (summaryLength(summary) > ALERT_SUMMARY_MAX) return `summary is limited to ${ALERT_SUMMARY_MAX} characters`;
  if ([...summary].some(isForbiddenInSummary)) return 'summary cannot contain control characters';
  return null;
}

/**
 * The shape of a PATCH /api/alerts/{id} body (backend: schemas.AlertPatch):
 * a verdict and a summary only with status dismissed, a known verdict, and
 * a summary within the limit. A denial here is a 422, as on the server.
 */
export function checkAlertPatchBody(body: Record<string, unknown>): Decision {
  const invalid = (reason: string): Decision => ({ allowed: false, reason, status: 422 });
  const { status, verdict, summary } = body;
  if (status !== 'acknowledged' && status !== 'dismissed') return invalid('status must be acknowledged or dismissed');
  const hasVerdict = verdict !== undefined && verdict !== null;
  const hasSummary = summary !== undefined && summary !== null;
  if (status !== 'dismissed' && (hasVerdict || hasSummary)) {
    return invalid('verdict and summary are allowed only with status dismissed');
  }
  if (hasVerdict && !(ALERT_VERDICTS as readonly unknown[]).includes(verdict)) {
    return invalid('verdict must be one of: true_positive, false_positive, benign');
  }
  if (hasSummary) {
    if (typeof summary !== 'string') return invalid('summary must be a string');
    // Code points, as the server counts them, and the server's message.
    if (summaryLength(summary) > ALERT_SUMMARY_RAW_MAX) {
      return invalid(`String should have at most ${ALERT_SUMMARY_RAW_MAX} characters`);
    }
    const problem = alertSummaryProblem(summary.trim());
    if (problem) return invalid(problem);
  }
  if ('expected_owner' in body) {
    const expected = body['expected_owner'];
    if (expected !== null && typeof expected !== 'string') return invalid('expected_owner must be a string or null');
    if (typeof expected === 'string' && summaryLength(expected) > EXPECTED_OWNER_MAX) {
      return invalid(`String should have at most ${EXPECTED_OWNER_MAX} characters`);
    }
  }
  return ALLOW;
}

/** backend: schemas.IP_EQUALS_MESSAGE. */
export const IP_EQUALS_MESSAGE =
  'ip = needs one IP address, such as 203.0.113.7 ' +
  '(not a range or part of an address; use contains for part of an address)';

/** Dotted IPv4 with four parts of 0-255, no leading zeros (Python's
 *  ipaddress rule). */
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

/** One IPv4 or IPv6 address, written exactly (backend: schemas._is_ip_address).
 *  IPv6 is checked with the URL parser; unlike Python it refuses a zone
 *  (fe80::1%eth0), which the UI never needs (the server still decides). */
export function isIpAddress(value: unknown): boolean {
  if (typeof value !== 'string' || value !== value.trim()) return false;
  if (IPV4.test(value)) return true;
  if (!value.includes(':') || /[[\]/%]/.test(value)) return false;
  try {
    new URL(`http://[${value}]/`);
    return true;
  } catch {
    return false;
  }
}

/** Why a rule condition is refused, or null. Only the rule the server adds
 *  on top of the shape: `ip =` needs one address (backend:
 *  schemas.RuleCondition._single_address). */
export function ruleConditionProblem(cond: { field?: unknown; operator?: unknown; value?: unknown }): string | null {
  if (cond.field === 'ip' && cond.operator === '=' && !isIpAddress(cond.value)) return IP_EQUALS_MESSAGE;
  return null;
}

/** A rule body's conditions, as the server checks them (422). */
export function checkRuleBody(body: Record<string, unknown>): Decision {
  const conditions = body['conditions'];
  if (!Array.isArray(conditions)) return ALLOW;
  for (const cond of conditions) {
    const problem = cond && typeof cond === 'object' ? ruleConditionProblem(cond as Record<string, unknown>) : null;
    if (problem) return { allowed: false, reason: problem, status: 422 };
  }
  return ALLOW;
}

/** Detection rules and behavioral settings. */
export function canManageConfiguration(user: CurrentUser | null): Decision {
  if (!user) return deny(DENY_REASONS.notAuthenticated);
  return user.role === 'admin' ? ALLOW : deny(DENY_REASONS.admin);
}
