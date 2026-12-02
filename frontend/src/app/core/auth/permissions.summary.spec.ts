import { alertSummaryProblem, checkAlertPatchBody, summaryLength } from './permissions';

/** The close summary rules, as on the server (schemas.alert_summary_problem
 *  and AlertPatch): format characters (Cf, except the zero width joiner) and
 *  line or paragraph separators (Zl, Zp) are refused like control
 *  characters, and lengths are code points, not UTF-16 units. */

const close = (summary: unknown) => checkAlertPatchBody({ status: 'dismissed', verdict: 'benign', summary });

describe('close summary characters and length', () => {
  it.each([
    ['U+200E left-to-right mark', '‎'],
    ['U+200F right-to-left mark', '‏'],
    ['U+061C Arabic letter mark', '؜'],
    ['U+200B zero width space', '​'],
    ['U+2028 line separator', ' '],
    ['U+2029 paragraph separator', ' '],
    ['U+FEFF zero width no-break space', '﻿'],
    ['U+00AD soft hyphen', '­'],
    ['U+E0041 tag letter A', '\u{E0041}'],
  ])('refuses %s', (_name, char) => {
    expect(alertSummaryProblem(`before${char}after`)).toBe('summary cannot contain control characters');
    expect(close(`before${char}after`)).toEqual({
      allowed: false, reason: 'summary cannot contain control characters', status: 422,
    });
  });

  it('allows the zero width joiner, so emoji sequences such as a family emoji fit', () => {
    const family = '\u{1F468}‍\u{1F469}‍\u{1F467}';
    expect(alertSummaryProblem(`Reported by ${family}`)).toBeNull();
    expect(close(`Reported by ${family}`)).toEqual({ allowed: true });
  });

  it('still allows plain text with accents and other scripts', () => {
    expect(alertSummaryProblem('Known scanner, 10.0.0.1 é中')).toBeNull();
  });

  it('fits 280 emoji (560 UTF-16 units) and refuses 281', () => {
    expect(summaryLength('\u{1F600}'.repeat(280))).toBe(280);
    expect(close('\u{1F600}'.repeat(280))).toEqual({ allowed: true });
    expect(close('\u{1F600}'.repeat(281))).toEqual({
      allowed: false, reason: 'summary is limited to 280 characters', status: 422,
    });
  });

  it('counts the raw limit in code points: 1000 emoji pass it and hit the 280 limit', () => {
    // 2000 UTF-16 units, 1000 code points: within the raw limit, as on the server.
    expect(close('\u{1F600}'.repeat(1000))).toEqual({
      allowed: false, reason: 'summary is limited to 280 characters', status: 422,
    });
  });

  it('gives the server\'s raw-length message past 1000 code points', () => {
    expect(close('\u{1F600}'.repeat(1001))).toEqual({
      allowed: false, reason: 'String should have at most 1000 characters', status: 422,
    });
    expect(close(' '.repeat(1001))).toEqual({
      allowed: false, reason: 'String should have at most 1000 characters', status: 422,
    });
  });
});
