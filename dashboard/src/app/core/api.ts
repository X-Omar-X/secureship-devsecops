import { HttpClient, HttpErrorResponse, HttpParams } from '@angular/common/http';
import { Injectable, inject, signal } from '@angular/core';
import { Observable } from 'rxjs';

import { FindingDetail, FindingFilters, FindingPage, Metrics, Project, Scan, Status } from './models';

@Injectable({ providedIn: 'root' })
export class Api {
  private readonly http = inject(HttpClient);

  projects(): Observable<Project[]> {
    return this.http.get<Project[]>('/api/projects');
  }

  metrics(project: number): Observable<Metrics> {
    return this.http.get<Metrics>(`/api/projects/${project}/metrics`);
  }

  scans(project: number): Observable<Scan[]> {
    return this.http.get<Scan[]>(`/api/projects/${project}/scans`);
  }

  findings(project: number, filters: FindingFilters): Observable<FindingPage> {
    let params = new HttpParams().set('page', filters.page);
    for (const key of ['status', 'severity', 'category', 'q'] as const) {
      if (filters[key]) params = params.set(key, filters[key]);
    }
    return this.http.get<FindingPage>(`/api/projects/${project}/findings`, { params });
  }

  finding(id: number): Observable<FindingDetail> {
    return this.http.get<FindingDetail>(`/api/findings/${id}`);
  }

  triage(id: number, status: Status, note: string): Observable<unknown> {
    return this.http.patch(`/api/findings/${id}`, { status, note });
  }

  importReport(report: unknown): Observable<Scan & { project_id: number }> {
    return this.http.post<Scan & { project_id: number }>('/api/scans', report);
  }
}

/** Which project the pages show. */
@Injectable({ providedIn: 'root' })
export class Selection {
  readonly projects = signal<Project[]>([]);
  readonly projectId = signal<number | null>(null);
  readonly error = signal('');
  readonly loaded = signal(false);
  private readonly api = inject(Api);

  reload(select?: number): void {
    this.api.projects().subscribe({
      next: (projects) => {
        this.projects.set(projects);
        const wanted = select ?? this.projectId();
        const match = projects.find((p) => p.id === wanted) ?? projects[0];
        this.projectId.set(match?.id ?? null);
        this.error.set('');
        this.loaded.set(true);
      },
      error: (error: HttpErrorResponse) => {
        this.error.set(message(error));
        this.loaded.set(true);
      },
    });
  }

  reset(): void {
    this.projects.set([]);
    this.projectId.set(null);
    this.error.set('');
    this.loaded.set(false);
  }
}

export function message(error: HttpErrorResponse): string {
  const detail = error.error?.error;
  if (typeof detail === 'string') return detail;
  return error.status === 0 || error.status >= 500
    ? 'The API is not reachable.'
    : `Request failed (${error.status}).`;
}
