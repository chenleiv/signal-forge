import type { ThreatAlert } from '../../shared/models/threat.models';

/** Graphemes of a command line shown on a collapsed row. The full text
 *  (up to the server's 1024 code points) is in the open row. */
export const COMMAND_LINE_ROW_MAX = 160;

export interface CutText {
  text: string;
  /** Shorter than the input: `text` ends with "…". */
  cut: boolean;
}

function graphemes(text: string): string[] {
  const Segmenter = (Intl as { Segmenter?: typeof Intl.Segmenter }).Segmenter;
  if (Segmenter) {
    return Array.from(new Segmenter(undefined, { granularity: 'grapheme' }).segment(text), s => s.segment);
  }
  // Code points: never splits a surrogate pair.
  return Array.from(text);
}

/** The first `max` graphemes and "…" when the text is longer. Never splits
 *  a surrogate pair or an emoji sequence. Plain text in, plain text out:
 *  render it with interpolation only. */
export function cutText(text: string, max: number): CutText {
  if (text.length <= max) return { text, cut: false };
  const parts = graphemes(text);
  if (parts.length <= max) return { text, cut: false };
  return { text: parts.slice(0, max).join('') + '…', cut: true };
}

/** "YYYY-MM-DD" of the detect time in the viewer's time zone; "unknown"
 *  for a date that does not parse. */
export function dayKey(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'unknown';
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const dd = String(d.getDate()).padStart(2, '0');
  return `${d.getFullYear()}-${mm}-${dd}`;
}

const DAY_FORMAT = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric', year: 'numeric' });

/** "Dec 21, 2026": absolute only, so a header never goes stale at midnight. */
export function dayLabel(key: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(key);
  if (!m) return 'Unknown date';
  return DAY_FORMAT.format(new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
}

export interface AlertDayGroup {
  key: string;
  label: string;
  alerts: ThreatAlert[];
}

/** Alerts under one header per detect day, newest day first. Inside a day
 *  the list keeps its order (a stable sort by day only), so an alert never
 *  moves within its day and never changes day. */
export function groupByDay(alerts: readonly ThreatAlert[]): AlertDayGroup[] {
  const byKey = new Map<string, ThreatAlert[]>();
  for (const a of alerts) {
    const key = dayKey(a.created_at);
    const list = byKey.get(key);
    if (list) list.push(a);
    else byKey.set(key, [a]);
  }
  const keys = [...byKey.keys()].sort((x, y) => {
    if (x === y) return 0;
    if (x === 'unknown') return 1;
    if (y === 'unknown') return -1;
    return x < y ? 1 : -1;
  });
  return keys.map(key => ({ key, label: dayLabel(key), alerts: byKey.get(key)! }));
}

/** "Execution via Command and Scripting Interpreter", or the parts there
 *  are: the technique ID when the server sends no name or tactic. */
export function tacticViaTechnique(alert: ThreatAlert): string {
  const technique = alert.mitre_technique_name || alert.mitre_technique;
  return alert.mitre_tactic ? `${alert.mitre_tactic} via ${technique}` : technique;
}
