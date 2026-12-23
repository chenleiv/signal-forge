import { ThreatAlert } from '../../shared/models/threat.models';
import { COMMAND_LINE_ROW_MAX, cutText, dayKey, dayLabel, groupByDay, tacticViaTechnique } from './alert-row-text';

/** Pure helpers of the EDR-style alert row: grapheme-safe cutting, day keys
 *  and labels, grouping, and "Tactic via technique". Times without "Z" are
 *  local, so the day does not depend on the machine's time zone. */

function makeAlert(id: string, created_at: string, extra: Partial<ThreatAlert> = {}): ThreatAlert {
  return {
    id, source: 'rule', detection_source: 'sigma_rule', type: 'SQLi', severity: 'high', ip: null,
    country: 'Germany', country_code: 'DE', affected_asset: 'Web Server', mitre_technique: 'T1190',
    confidence_score: 80, risk_score: 60, message: id, status: 'new', created_at,
    acknowledged_at: null, event_timeline: [], ...extra,
  };
}

describe('cutText', () => {
  it('keeps text at or under the limit', () => {
    expect(cutText('cmd.exe /c whoami', 17)).toEqual({ text: 'cmd.exe /c whoami', cut: false });
    expect(cutText('', 5)).toEqual({ text: '', cut: false });
  });

  it('cuts after the limit and adds an ellipsis', () => {
    expect(cutText('abcdef', 4)).toEqual({ text: 'abcd…', cut: true });
  });

  it('never splits a surrogate pair', () => {
    const { text, cut } = cutText('😀'.repeat(10), 3);
    expect(cut).toBe(true);
    expect(text).toBe('😀😀😀…');
    expect(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/.test(text)).toBe(false);
  });

  it('keeps an emoji sequence (ZWJ) whole', () => {
    const family = '👨‍👩‍👧';
    expect(cutText(family.repeat(3), 2).text).toBe(family + family + '…');
  });

  it('falls back to code points without Intl.Segmenter', () => {
    const original = Intl.Segmenter;
    (Intl as { Segmenter?: unknown }).Segmenter = undefined;
    try {
      expect(cutText('😀'.repeat(5), 2)).toEqual({ text: '😀😀…', cut: true });
    } finally {
      (Intl as { Segmenter?: unknown }).Segmenter = original;
    }
  });

  it('the row limit is 160 graphemes', () => {
    expect(COMMAND_LINE_ROW_MAX).toBe(160);
    expect(cutText('x'.repeat(200), COMMAND_LINE_ROW_MAX).text).toBe('x'.repeat(160) + '…');
  });
});

describe('dayKey and dayLabel', () => {
  it('uses the local calendar day', () => {
    expect(dayKey('2026-12-21T00:00:01')).toBe('2026-12-21');
    expect(dayKey('2026-12-21T23:59:59')).toBe('2026-12-21');
  });

  it('marks a date that does not parse', () => {
    expect(dayKey('not a date')).toBe('unknown');
    expect(dayLabel('unknown')).toBe('Unknown date');
  });

  it('labels with the absolute date only', () => {
    expect(dayLabel('2026-12-21')).toBe('Dec 21, 2026');
    expect(dayLabel('2025-08-12')).toBe('Aug 12, 2025');
  });
});

describe('groupByDay', () => {
  it('puts the newest day first and keeps the order inside a day', () => {
    const groups = groupByDay([
      makeAlert('a', '2026-12-21T09:00:00'),
      makeAlert('b', '2026-12-20T18:00:00'),
      makeAlert('c', '2026-12-21T12:00:00'),   // out of order inside its day: kept
      makeAlert('d', '2026-12-19T08:00:00'),
    ]);
    expect(groups.map(g => g.key)).toEqual(['2026-12-21', '2026-12-20', '2026-12-19']);
    expect(groups[0].alerts.map(a => a.id)).toEqual(['a', 'c']);
    expect(groups[0].label).toBe('Dec 21, 2026');
  });

  it('puts alerts with an unknown date last', () => {
    const groups = groupByDay([makeAlert('x', 'bad'), makeAlert('y', '2026-12-21T09:00:00')]);
    expect(groups.map(g => g.key)).toEqual(['2026-12-21', 'unknown']);
  });

  it('is empty for no alerts', () => {
    expect(groupByDay([])).toEqual([]);
  });
});

describe('tacticViaTechnique', () => {
  it('joins the tactic and the technique name', () => {
    const a = makeAlert('a', '2026-12-21T09:00:00', {
      mitre_tactic: 'Initial Access', mitre_technique_name: 'Exploit Public-Facing Application',
    });
    expect(tacticViaTechnique(a)).toBe('Initial Access via Exploit Public-Facing Application');
  });

  it('falls back to the technique ID from an older server', () => {
    expect(tacticViaTechnique(makeAlert('a', '2026-12-21T09:00:00'))).toBe('T1190');
  });
});
