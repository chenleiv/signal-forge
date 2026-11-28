import { TestBed } from '@angular/core/testing';
import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { firstValueFrom } from 'rxjs';
import { signal } from '@angular/core';

import { demoModeInterceptor } from './demo-mode.interceptor';
import { DemoModeService } from '../services/demo-mode.service';
import { AuthService } from '../services/auth';
import { CurrentUser } from '../auth/permissions';

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };

describe('demoModeInterceptor: dismissed alerts', () => {
  let http: HttpClient;
  let server: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(withInterceptors([demoModeInterceptor])),
        provideHttpClientTesting(),
        { provide: AuthService, useValue: { currentUser: signal(ALICE) } },
      ],
    });
    http   = TestBed.inject(HttpClient);
    server = TestBed.inject(HttpTestingController);
    TestBed.inject(DemoModeService).enabled.set(true);
  });

  afterEach(() => server.verify());

  const read = async (params?: Record<string, string>) => {
    const pending = firstValueFrom(http.get<{ id: string; status: string }[]>('/api/alerts', { params }));
    server.expectOne(r => r.url === '/api/alerts').flush([{ id: 'a1', status: 'new' }, { id: 'a2', status: 'new' }]);
    return pending;
  };

  it('passes include_dismissed to the overlay, so a locally dismissed alert is listed', async () => {
    await read();
    await firstValueFrom(http.patch('/api/alerts/a1', { status: 'dismissed' }));

    expect((await read()).map(a => a.id)).toEqual(['a2']);
    expect(await read({ include_dismissed: 'true' })).toEqual([
      expect.objectContaining({ id: 'a1', status: 'dismissed' }),
      expect.objectContaining({ id: 'a2', status: 'new' }),
    ]);
  });
});
