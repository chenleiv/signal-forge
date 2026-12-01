import { TestBed } from '@angular/core/testing';
import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { firstValueFrom } from 'rxjs';
import { signal } from '@angular/core';

import { demoModeInterceptor } from './demo-mode.interceptor';
import { DemoModeService } from '../services/demo-mode.service';
import { AuthService } from '../services/auth';
import { CurrentUser } from '../auth/permissions';

const ANALYST: CurrentUser = { username: 'analyst', display_name: 'Tier 1 Analyst', role: 'analyst' };

interface Row { id: string; status: string; created_at: string; owner?: string | null; closed_by?: string | null }
const row = (id: string, minute: number): Row =>
  ({ id, status: 'new', created_at: `2026-11-30T09:0${minute}:00Z` });

describe('demoModeInterceptor: alerts taken or closed after the server drops them', () => {
  let http: HttpClient;
  let server: HttpTestingController;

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
    TestBed.inject(DemoModeService).enabled.set(true);
  });

  afterEach(() => server.verify());

  const read = async (rows: Row[], params?: Record<string, string>) => {
    const pending = firstValueFrom(http.get<Row[]>('/api/alerts', { params }));
    server.expectOne(r => r.url === '/api/alerts' && r.method === 'GET').flush(rows);
    return pending;
  };

  it('sends no write and keeps both alerts after the poll stops returning them', async () => {
    await read([row('a3', 3), row('a2', 2), row('a1', 1)], { include_dismissed: 'true' });
    await firstValueFrom(http.patch('/api/alerts/a1', { status: 'acknowledged' }));
    await firstValueFrom(http.patch('/api/alerts/a2', { status: 'dismissed', verdict: 'benign', summary: null }));
    server.expectNone(r => r.method !== 'GET');

    const later = [row('a5', 5), row('a4', 4), row('a3', 3)];
    const active = await read(later);
    expect(active.map(a => a.id)).toEqual(['a5', 'a4', 'a3', 'a1']);
    expect(active.find(a => a.id === 'a1')).toEqual(expect.objectContaining({ status: 'acknowledged', owner: 'analyst' }));

    const withClosed = await read(later, { include_dismissed: 'true' });
    expect(withClosed.map(a => a.id)).toEqual(['a5', 'a4', 'a3', 'a2', 'a1']);
    expect(withClosed.find(a => a.id === 'a2')).toEqual(expect.objectContaining({ status: 'dismissed', closed_by: 'analyst' }));
  });
});
