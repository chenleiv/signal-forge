import { HttpErrorResponse, HttpEvent, HttpInterceptorFn, HttpParams, HttpRequest, HttpResponse } from '@angular/common/http';
import { inject } from '@angular/core';
import { Observable, catchError, delay, filter, forkJoin, map, of, throwError } from 'rxjs';
import { DemoModeService } from '../services/demo-mode.service';
import { DemoSimulatorService } from '../services/demo-simulator.service';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const PASS_THROUGH_WRITES = new Set(['/auth/login', '/auth/logout']);
const SIMULATED_LATENCY_MS = 150;
const ALERTS_SUMMARY = '/api/alerts/summary';
const STATUS_TEXT: Record<403 | 409 | 422, string> = {
  403: 'Forbidden',
  409: 'Conflict',
  422: 'Unprocessable Content',
};

/**
 * Demo mode, client side: writes are checked against the permission matrix,
 * then simulated locally (never sent); GETs get the local overlay; a server
 * 403 shows as a notice. UX only: the server enforces read-only mode anyway.
 * The alerts summary is recomputed from the overlaid alert list, fetched
 * with it (one extra GET, demo only), so it matches the tabs.
 */
export const demoModeInterceptor: HttpInterceptorFn = (req, next) => {
  const demo = inject(DemoModeService);
  const sim  = inject(DemoSimulatorService);
  const path = new URL(req.url, window.location.origin).pathname;

  if (demo.enabled() && !SAFE_METHODS.has(req.method) && !PASS_THROUGH_WRITES.has(path)) {
    // Same permission matrix as the server: a denied action fails like the
    // real API would (403, 409 for a closed alert, or 422 for an invalid
    // body, + reason), simulated or not.
    const decision = sim.authorize(req, path);
    if (!decision.allowed) {
      demo.showDenied(decision.reason);
      const status = decision.status ?? 403;
      return throwError(() => new HttpErrorResponse({
        status, statusText: STATUS_TEXT[status], url: req.url, error: { detail: decision.reason },
      }));
    }
    const result = sim.simulate(req, path);
    if (result) {
      demo.showSimulated();
      return of(new HttpResponse({ status: 200, body: result.body, url: req.url }))
        .pipe(delay(SIMULATED_LATENCY_MS));
    }
  }

  const response$ = demo.enabled() && req.method === 'GET' && path === ALERTS_SUMMARY
    ? summaryWithOverlay(req, next, sim)
    : next(req);

  return response$.pipe(
    map(event =>
      demo.enabled() && req.method === 'GET' && event instanceof HttpResponse && path !== ALERTS_SUMMARY
        ? event.clone({ body: sim.overlay(path, event.body, req.params.get('include_dismissed') === 'true') })
        : event,
    ),
    catchError((err: HttpErrorResponse) => {
      const detail: unknown = err.error?.detail;
      if (err.status === 403 && detail === 'Read-only demo') {
        demo.showBlocked();
      } else if (err.status === 403 && typeof detail === 'string') {
        demo.showDenied(detail);  // e.g. "Only the assignee or an admin can …"
      }
      return throwError(() => err);
    }),
  );
};

/** The summary and the full alert list (include_dismissed) together, the
 *  summary's alert counts recomputed from the overlaid list. If the list
 *  fails, the server's summary as it is. */
function summaryWithOverlay(
  req: HttpRequest<unknown>,
  next: (req: HttpRequest<unknown>) => Observable<HttpEvent<unknown>>,
  sim: DemoSimulatorService,
): Observable<HttpEvent<unknown>> {
  const responseOf = (r: HttpRequest<unknown>) =>
    next(r).pipe(filter((e): e is HttpResponse<unknown> => e instanceof HttpResponse));
  const listReq = req.clone({
    url: req.url.replace(ALERTS_SUMMARY, '/api/alerts'),
    params: new HttpParams().set('include_dismissed', 'true'),
  });
  return forkJoin([
    responseOf(req),
    responseOf(listReq).pipe(catchError(() => of(null))),
  ]).pipe(map(([summary, list]) =>
    list ? summary.clone({ body: sim.overlaySummary(summary.body, list.body) }) : summary));
}
