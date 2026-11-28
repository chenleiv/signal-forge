import { TestBed } from '@angular/core/testing';
import { HttpRequest, provideHttpClient } from '@angular/common/http';
import { signal } from '@angular/core';
import { DemoSimulatorService } from './demo-simulator.service';
import { AuthService } from './auth';
import { CurrentUser } from '../auth/permissions';

const ALICE: CurrentUser = { username: 'alice', display_name: 'Alice Chen', role: 'analyst' };

describe('DemoSimulatorService: alerts dismissed in the browser', () => {
  let sim: DemoSimulatorService;
  const serverAlerts = [
    { id: 'a1', status: 'new' },
    { id: 'a2', status: 'new' },
  ];

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), { provide: AuthService, useValue: { currentUser: signal(ALICE) } }],
    });
    sim = TestBed.inject(DemoSimulatorService);
    sim.overlay('/api/alerts', serverAlerts);
    sim.simulate(new HttpRequest('PATCH', '/api/alerts/a1', { status: 'dismissed' }), '/api/alerts/a1');
  });

  it('leaves them out of a normal alerts read, as before', () => {
    const result = sim.overlay('/api/alerts', serverAlerts) as { id: string }[];
    expect(result.map(a => a.id)).toEqual(['a2']);
  });

  it('keeps them, marked dismissed, when the read asked for dismissed alerts', () => {
    const result = sim.overlay('/api/alerts', serverAlerts, true) as { id: string; status: string }[];
    expect(result).toEqual([
      expect.objectContaining({ id: 'a1', status: 'dismissed' }),
      expect.objectContaining({ id: 'a2', status: 'new' }),
    ]);
  });
});
