import { TestBed } from '@angular/core/testing';
import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { firstValueFrom } from 'rxjs';
import { signal } from '@angular/core';

import { demoModeInterceptor } from './demo-mode.interceptor';
import { DemoModeService } from '../services/demo-mode.service';
import { AuthService } from '../services/auth';
import { CurrentUser } from '../auth/permissions';
import { AlertSummaryMetrics, ThreatAlert } from '../../shared/models/threat.models';

/** Demo mode: the server never sees a take or close, so its summary would
 *  disagree with the tabs. The summary is recomputed from the overlaid list. */

const ANALYST: CurrentUser = { username: 'analyst', display_name: 'Tier 1 Analyst', role: 'analyst' };

const row = (id: string, minute: number, extra: Partial<ThreatAlert> = {}): Partial<ThreatAlert> => ({
  id, status: 'new', type: 'SQLi', severity: 'high', created_at: `2026-11-30T09:${String(minute).padStart(2, '0')}:00Z`,
  acknowledged_at: null, owner: null, ...extra,
});

const SERVER_SUMMARY: AlertSummaryMetrics = {
  active_threats: 3, critical_alerts: 1, mttr_min: null, top_attack_type: 'SQLi', blocked_indicators: 7,
};

describe('demoModeInterceptor: the alerts summary matches the tabs', () => {
  let http: HttpClient;
  let server: HttpTestingController;
  let demo: DemoModeService;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(withInterceptors([demoModeInterceptor])),
        provideHttpClientTesting(),
        { provide: AuthService, useValue: { currentUser: signal(ANALYST) } },
      ],
    });
    http   = TestBed.inject(HttpClient);
    server = TestBed.inject(HttpTestingController);
    demo   = TestBed.inject(DemoModeService);
    demo.enabled.set(true);
  });

  afterEach(() => server.verify());

  const ROWS = [
    row('a3', 3, { type: 'DDoS', severity: 'critical' }),
    row('a2', 2),
    row('a1', 1),
  ];

  const list = (rows: Partial<ThreatAlert>[]) =>
    server.expectOne(r => r.url === '/api/alerts' && r.params.get('include_dismissed') === 'true').flush(rows);

  const summary = async (rows: Partial<ThreatAlert>[]) => {
    const pending = firstValueFrom(http.get<AlertSummaryMetrics>('/api/alerts/summary'));
    server.expectOne('/api/alerts/summary').flush(SERVER_SUMMARY);
    list(rows);
    return pending;
  };

  it('counts a take and a close made in the browser, and keeps Blocked IPs from the server', async () => {
    const seen = firstValueFrom(http.get('/api/alerts', { params: { include_dismissed: 'true' } }));
    list(ROWS);
    await seen;
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date('2026-11-30T09:06:00Z'));   // a1 taken 5 minutes after it was created
      const taking = firstValueFrom(http.patch('/api/alerts/a1', { status: 'acknowledged' }));
      await vi.runAllTimersAsync();
      await taking;
      const closing = firstValueFrom(http.patch('/api/alerts/a3', { status: 'dismissed', verdict: 'benign', summary: null }));
      await vi.runAllTimersAsync();
      await closing;
    } finally {
      vi.useRealTimers();
    }
    server.expectNone(r => r.method !== 'GET');

    const s = await summary(ROWS);
    expect(s).toEqual({
      active_threats: 2,        // a3 closed here: Main 1 (a2) + Investigation 1 (a1)
      critical_alerts: 0,       // a3 was the critical one
      mttr_min: 5,
      top_attack_type: 'SQLi',
      blocked_indicators: 7,
    });
  });

  it('with nothing changed here, recomputes the same counts the list gives', async () => {
    const s = await summary(ROWS);
    expect(s).toEqual({
      active_threats: 3, critical_alerts: 1, mttr_min: null, top_attack_type: 'SQLi', blocked_indicators: 7,
    });
  });

  it('falls back to the server summary when the list request fails', async () => {
    const pending = firstValueFrom(http.get<AlertSummaryMetrics>('/api/alerts/summary'));
    server.expectOne('/api/alerts/summary').flush(SERVER_SUMMARY);
    server.expectOne(r => r.url === '/api/alerts').flush('boom', { status: 500, statusText: 'Server Error' });
    expect(await pending).toEqual(SERVER_SUMMARY);
  });

  it('sends no extra request outside demo mode', async () => {
    demo.enabled.set(false);
    const pending = firstValueFrom(http.get<AlertSummaryMetrics>('/api/alerts/summary'));
    server.expectOne('/api/alerts/summary').flush(SERVER_SUMMARY);
    server.expectNone('/api/alerts');
    expect(await pending).toEqual(SERVER_SUMMARY);
  });
});
