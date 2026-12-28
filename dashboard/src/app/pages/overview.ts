import { DatePipe, DecimalPipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { Component, computed, effect, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';

import { Api, Selection, message } from '../core/api';
import { Metrics } from '../core/models';
import { BarList } from '../shared/bar-list';
import { label, location, openTotal } from '../shared/format';
import { SeverityBadge } from '../shared/severity-badge';
import { TrendChart } from '../shared/trend-chart';

@Component({
  selector: 'app-overview',
  imports: [BarList, TrendChart, SeverityBadge, RouterLink, DatePipe, DecimalPipe],
  template: `
    @if (error()) { <p class="notice" role="alert">{{ error() }}</p> }
    @if (metrics(); as data) {
      @if (problems().length) {
        <div class="notice" role="alert">
          <strong>⚠ The latest scan is {{ data.latest_scan?.status }}.</strong>
          Missing results do not mean the project is clean.
          <ul>
            @for (problem of problems(); track problem.name) {
              <li>{{ problem.name }}: {{ problem.status }} {{ problem.message }}</li>
            }
          </ul>
        </div>
      }
      <section class="tiles">
        <div class="card"><span>Open findings</span><b>{{ data.open_total }}</b></div>
        <div class="card"><span>Fix first (P1)</span><b>{{ data.by_priority['P1'] }}</b></div>
        <div class="card"><span>Resolved</span><b>{{ data.by_status['resolved'] }}</b></div>
        <div class="card">
          <span>Mean time to resolve</span>
          <b>{{ data.mean_hours_to_resolve === null ? '—' : (data.mean_hours_to_resolve | number: '1.0-1') + ' h' }}</b>
        </div>
      </section>
      <section class="grid2">
        <div class="card"><h2>Open by severity</h2><app-bar-list [counts]="data.by_severity" [bySeverity]="true" /></div>
        <div class="card"><h2>Open by category</h2><app-bar-list [counts]="data.by_category" /></div>
      </section>
      <section class="card">
        <h2>Open findings over time</h2>
        <app-trend-chart [points]="data.trend" />
        <details>
          <summary>Show as table</summary>
          <table>
            <thead><tr><th>Scan</th><th>Status</th><th class="num">Open</th><th class="num">New</th><th class="num">Resolved</th></tr></thead>
            <tbody>
              @for (point of data.trend; track $index) {
                <tr>
                  <td>{{ point.started_at | date: 'medium' }}</td><td>{{ point.status }}</td>
                  <td class="num">{{ total(point.open_counts) }}</td>
                  <td class="num">{{ point.new_count }}</td><td class="num">{{ point.resolved_count }}</td>
                </tr>
              }
            </tbody>
          </table>
        </details>
      </section>
      <section class="card">
        <h2>Highest risk</h2>
        @if (data.top_risks.length) {
          <table>
            <thead><tr><th>Risk</th><th>Severity</th><th>Finding</th><th>Location</th></tr></thead>
            <tbody>
              @for (finding of data.top_risks; track finding.id) {
                <tr>
                  <td>{{ finding.priority }} · {{ finding.risk_score }}</td>
                  <td><app-severity [severity]="finding.severity" /></td>
                  <td><a [routerLink]="['/findings', finding.id]">{{ finding.title }}</a></td>
                  <td class="path">{{ where(finding) }}</td>
                </tr>
              }
            </tbody>
          </table>
        } @else {
          <p class="muted">No open findings recorded.</p>
        }
      </section>
    }
  `,
})
export class Overview {
  private readonly api = inject(Api);
  private readonly selection = inject(Selection);
  readonly metrics = signal<Metrics | null>(null);
  readonly error = signal('');
  readonly total = openTotal;
  readonly where = location;

  readonly problems = computed(() => {
    const scan = this.metrics()?.latest_scan;
    if (!scan) return [];
    return Object.entries(scan.scanners)
      .filter(([, info]) => info.status !== 'success')
      .map(([name, info]) => ({ name, status: label(info.status), message: info.message ?? '' }));
  });

  constructor() {
    effect((onCleanup) => {
      const project = this.selection.projectId();
      this.metrics.set(null);
      this.error.set('');
      if (project === null) return;
      const request = this.api.metrics(project).subscribe({
        next: (metrics) => this.metrics.set(metrics),
        error: (error: HttpErrorResponse) => this.error.set(message(error)),
      });
      onCleanup(() => request.unsubscribe());
    });
  }
}
