export type ThreatLevel = 'critical' | 'high' | 'medium' | 'low';
export type AttackType = 'SQLi' | 'DDoS' | 'BruteForce' | 'PortScan' | 'Malware' | 'RepeatedIP' | 'Escalation';

export const ATTACK_TYPES = ['SQLi', 'DDoS', 'BruteForce', 'PortScan', 'Malware'] as const;
export const REGIONS      = ['US', 'EU', 'RU', 'CN', 'IL', 'BR'] as const;

export const DETECTION_SOURCE_LABELS: Record<string, string> = {
  sigma_rule:           'Sigma Rule',
  behavioral_detection: 'Behavioral',
  threat_intelligence:  'Threat Intel',
  correlation_engine:   'Correlation',
  yara_detection:       'YARA',
};

// Severity colors are theme CSS variables (see src/styles.scss), so they follow
// the light and dark theme. Use them in style bindings or D3 .style(), never in
// SVG presentation attributes, which cannot resolve var().
// SEVERITY_COLORS is the fill tier, for dots, stripes and strokes (3:1).
// SEVERITY_TEXT_COLORS is the text tier, for readable labels (4.5:1).
export const SEVERITY_COLORS: Record<string, string> = {
  critical: 'var(--c-sev-critical-fill)',
  high:     'var(--c-sev-high-fill)',
  medium:   'var(--c-sev-medium-fill)',
  low:      'var(--c-sev-low-fill)',
};

export const SEVERITY_TEXT_COLORS: Record<string, string> = {
  critical: 'var(--c-sev-critical)',
  high:     'var(--c-sev-high)',
  medium:   'var(--c-sev-medium)',
  low:      'var(--c-sev-low)',
};

/** A translucent tint of a color, including a var() color: `pct` is 0 to 100. */
export function tint(color: string, pct: number): string {
  return `color-mix(in srgb, ${color} ${pct}%, transparent)`;
}

function scoreToLevel(score: number): ThreatLevel {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 40) return 'medium';
  return 'low';
}

/** Fill tier color for a risk score, for gauges and bars. */
export function scoreToColor(score: number): string {
  return SEVERITY_COLORS[scoreToLevel(score)];
}

/** Text tier color for a risk score, for labels. */
export function scoreToTextColor(score: number): string {
  return SEVERITY_TEXT_COLORS[scoreToLevel(score)];
}

export interface ThreatEvent {
  ip: string;
  score: number;
  threat_level: ThreatLevel;
  attack_type: AttackType;
  timestamp: string;
  region: string;
  lat?: number;
  lng?: number;
  // DDoS
  packet_rate?: number;
  duration_sec?: number;
  protocol?: string;
  // SQLi
  payload?: string;
  target_endpoint?: string;
  // BruteForce
  attempts?: number;
  username?: string;
  service?: string;
  // PortScan
  ports_scanned?: number[];
  scan_type?: string;
  // Malware
  family?: string;
  hash?: string;
  c2_domain?: string;
  // Behavioral
  dominant_attack?: string;
  event_count_10m?: number;
  overall_avg?: number;
  recent_avg?: number;
}

export interface ThreatStats {
  severity_counts: Record<ThreatLevel, number>;
  attack_types: Partial<Record<AttackType, number>>;
  events_per_min: { minute: string; count: number }[];
  top_ips: { ip: string; count: number; score: number; threat_level: ThreatLevel }[];
}

export interface IpHistory {
  ip: string;
  score: number;
  threat_level: ThreatLevel;
  /** The newest 50 events at most. */
  events: ThreatEvent[];
  /** Every stored event for this IP; absent when there are none. */
  total_events?: number;
  regions: string[];
  mitre_tags: string[];
  abuse_confidence?: number;
  country_code?: string;
  isp?: string;
  total_reports?: number;
}

export interface IpGeo {
  country: string;
  country_code: string;
  city: string;
  org: string;
  asn: string;
  timezone: string;
}

export interface RelatedIp {
  ip: string;
  shared_attacks: string[];
  score: number;
  threat_level: ThreatLevel;
  event_count: number;
}


export interface HuntQuery {
  ip?: string;
  attack_type?: string;
  region?: string;
  min_score?: number;
  max_score?: number;
}

export interface SavedHunt {
  id: string;
  name: string;
  query: HuntQuery;
  created_at: string;
  result_count: number;
  /** Username of the creator; null for a hunt with no recorded owner. */
  created_by?: string | null;
}

export type HuntResult = ThreatEvent;

export interface RuleCondition {
  field: 'score' | 'attack_type' | 'region' | 'ip';
  operator: '>' | '<' | '=' | 'contains';
  value: string | number;
}

export type RuleAction = 'alert' | 'incident' | 'block';

export interface DetectionRule {
  id: string;
  name: string;
  enabled: boolean;
  conditions: RuleCondition[];
  logic: 'AND' | 'OR';
  actions: RuleAction[];
  created_at: string;
  match_count: number;
}

export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'closed';

export interface IncidentNote {
  author: string;
  text: string;
  at: string;
}

export type UserRole = 'admin' | 'manager' | 'analyst';

/** A user as listed by GET /api/users (never includes credentials). */
export interface UserSummary {
  username: string;
  display_name: string;
  role: UserRole;
}

/** GET /api/users/directory: every name ever used, including deleted users. */
export interface UserDirectoryEntry {
  username: string;
  display_name: string;
  deleted: boolean;
}

export interface NewUser {
  username: string;
  display_name: string;
  role: UserRole;
  password: string;
}

export interface Incident {
  id: string;
  title: string;
  severity: ThreatLevel;
  status: IncidentStatus;
  attack_type: AttackType;
  source_ip?: string;
  source_region: string;
  event_count: number;
  assigned_to: string | null;
  created_at: string;
  updated_at: string;
  mitre_tags: string[];
  notes: IncidentNote[];
  completed_tasks: number[];
  /** Set when the case is closed, cleared when it is reopened; null or
   *  missing on a case closed without a verdict or before verdicts were
   *  recorded ("No verdict"). Same values as an alert's verdict. */
  verdict?: AlertVerdict | null;
  /** The close summary, trimmed; null when none was given. */
  summary?: string | null;
  /** Username of whoever closed the case. */
  closed_by?: string | null;
  /** When the case was closed (UTC ISO). */
  closed_at?: string | null;
}

export type AlertStatus = 'new' | 'acknowledged' | 'dismissed';

/** How a closed alert was judged (backend: schemas.AlertPatch). */
export type AlertVerdict = 'true_positive' | 'false_positive' | 'benign';

export const ALERT_VERDICTS: readonly AlertVerdict[] = ['true_positive', 'false_positive', 'benign'];

export const ALERT_VERDICT_LABELS: Record<AlertVerdict, string> = {
  true_positive: 'True positive',
  false_positive: 'False positive',
  benign: 'Benign',
};

/**
 * The note a reopen adds with the closure it clears, or null when there is
 * nothing to keep (a case closed before verdicts were recorded). The exact
 * text of the server's (backend: routers/incidents._reopen_note); the demo
 * simulator writes it.
 */
export function reopenNote(inc: Pick<Incident, 'verdict' | 'summary' | 'closed_by' | 'closed_at'>): string | null {
  const { verdict, summary, closed_by, closed_at } = inc;
  if (!verdict && !summary && !closed_by) return null;
  const parts = [`Reopened. Previous verdict: ${verdict ? ALERT_VERDICT_LABELS[verdict] : 'none'}.`];
  if (closed_by) parts.push(`Closed by ${closed_by}` + (closed_at ? ` at ${closed_at}.` : '.'));
  if (summary) parts.push(`Summary: ${summary}`);
  return parts.join(' ');
}

/** Close summary limit, in characters (code points) after trimming. */
export const ALERT_SUMMARY_MAX = 280;
export type AlertSource = 'behavioral' | 'rule';
export type DetectionSource =
  | 'sigma_rule'
  | 'behavioral_detection'
  | 'threat_intelligence'
  | 'correlation_engine'
  | 'yara_detection';

export type AlertTimelineEntryType = 'detection' | 'attempt' | 'behavior' | 'alert' | 'response';

export interface AlertTimelineEntry {
  event: string;
  description: string;
  type: AlertTimelineEntryType;
  at: string;
}

export interface AlertSummaryMetrics {
  active_threats: number;
  critical_alerts: number;
  /** Avg time to take: mean minutes from creation to the first take; null when none is taken. */
  mttr_min: number | null;
  top_attack_type: string;
  blocked_indicators: number;
}

/** One input of an alert's risk score: value 0-100, its weight in the score,
 *  and whether it is a simulated placeholder rather than a lookup. */
export interface RiskFactor {
  value: number;
  weight: number;
  simulated: boolean;
}

export type RiskFactorKey = 'geo' | 'recent_activity' | 'reputation' | 'asset' | 'confidence';

/** The process an alert names (backend: endpoint_context.build_endpoint).
 *  Every string is untrusted text: render it as text only, never as HTML. */
export interface AlertProcess {
  /** One process start; AlertEndpoint.processes links on guid and parent_guid. */
  guid: string;
  pid: number;
  /** Image name, at most 64 code points. */
  name: string;
  /** At most 1024 code points (backend: COMMAND_LINE_MAX). Control, bidi
   *  and separator characters arrive as a visible "\u{202E}" escape. */
  command_line: string;
  /** The server cut the command line at its cap. */
  command_line_truncated: boolean;
  parent_guid: string | null;
  parent_name: string | null;
}

export type EndpointOs = 'windows' | 'linux';

export type ProcessVerdict = 'malicious' | 'suspicious' | 'normal';

/** One process in an alert's process tree (backend:
 *  endpoint_context.validate_process_tree). The AlertProcess fields plus the
 *  user and a verdict. Every string is untrusted text: render it as text
 *  only, never as HTML. */
export interface ProcessNode extends AlertProcess {
  /** At most 104 code points; null when the source does not know it. */
  user: string | null;
  verdict: ProcessVerdict;
}

/** The host, user and process of an alert. Simulated in every mode: no
 *  endpoint sensor is connected. */
export interface AlertEndpoint {
  hostname: string;
  os: EndpointOs;
  /** Null on a network flood (no process on the host). */
  user: string | null;
  process: AlertProcess | null;
  /** The process tree around `process`, in pre-order with siblings in
   *  source order: at most 16 nodes, depth at most 8, exactly one root
   *  (parent_guid null). `process` is the node with the same guid. Null on
   *  a network flood or when the server refused the tree; absent from
   *  older payloads and test stubs. */
  processes?: ProcessNode[] | null;
  simulated: boolean;
}

export interface ThreatAlert {
  id: string;
  source: AlertSource;
  detection_source: DetectionSource;
  type: string;
  severity: ThreatLevel;
  ip: string | null;
  country: string;
  country_code: string;
  affected_asset: string;
  mitre_technique: string;
  /** MITRE tactic of mitre_technique, such as "Execution". Missing on
   *  alerts from older servers. */
  mitre_tactic?: string | null;
  mitre_tactic_id?: string | null;
  mitre_technique_name?: string | null;
  /** Missing on alerts from older servers. */
  endpoint?: AlertEndpoint | null;
  confidence_score: number;
  risk_score: number;
  /** The inputs of risk_score. Missing on alerts from older servers. */
  risk_factors?: Record<RiskFactorKey, RiskFactor>;
  message: string;
  status: AlertStatus;
  created_at: string;
  /** The first time the alert was taken; a takeover does not change it. */
  acknowledged_at: string | null;
  /** Username of whoever took the alert; null or missing when nobody has. */
  owner?: string | null;
  /** The latest take, including a takeover. */
  taken_at?: string | null;
  /** Set when the alert is closed (dismissed); null or missing otherwise,
   *  and on an alert closed without a verdict. */
  verdict?: AlertVerdict | null;
  /** The close summary, trimmed; null or missing when none was given. */
  summary?: string | null;
  /** Username of whoever closed the alert. */
  closed_by?: string | null;
  closed_at?: string | null;
  event_timeline: AlertTimelineEntry[];
}
