import { HttpErrorResponse } from '@angular/common/http';
import { Component, computed, effect, inject, signal, untracked } from '@angular/core';
import { RouterLink } from '@angular/router';

import { Api, Selection, message } from '../core/api';
import { CATEGORIES, FindingFilters, FindingPage, SEVERITIES, STATUSES } from '../core/models';
import { label, location } from '../shared/format';
import { SeverityBadge } from '../shared/severity-badge';

@Component({
  selector: 'app-findings',
  imports: [SeverityBadge, RouterLink],
  template: `
    <div class="filters">
      <label>Status
        <select (change)="set('status', $event)">
          <option value="">All</option>
          @for (s of statuses; track s) { <option [value]="s" [selected]="s === filters().status">{{ name(s) }}</option> }
        </select>
      </label>
      <label>Severity
        <select (change)="set('severity', $event)">
          <option value="">All</option>
          @for (s of severities; track s) { <option [value]="s">{{ name(s) }}</option> }
        </select>
      </label>
      <label>Category
        <select (change)="set('category', $event)">
          <option value="">All</option>
          @for (c of categories; track c) { <option [value]="c">{{ name(c) }}</option> }
        </select>
      </label>
      <label>Search title <input type="search" maxlength="200" (change)="set('q', $event)" /></label>
    </div>
    @if (error()) { <p class="notice" role="alert">{{ error() }}</p> }
    @if (page(); as data) {
      <section class="card">
        <p class="muted">{{ data.total }} finding(s), highest risk first</p>
        <table>
          <thead><tr><th>Risk</th><th>Severity</th><th>Finding</th><th>Location</th><th>Tools</th><th>Status</th></tr></thead>
          <tbody>
            @for (finding of data.items; track finding.id) {
              <tr>
                <td>{{ finding.priority }} · {{ finding.risk_score }}</td>
                <td><app-severity [severity]="finding.severity" /></td>
                <td><a [routerLink]="['/findings', finding.id]">{{ finding.title }}</a></td>
                <td class="path">{{ where(finding) }}</td>
                <td>{{ finding.detected_by.join(', ') }}</td>
                <td>{{ name(finding.status) }}</td>
              </tr>
            } @empty {
              <tr><td colspan="6" class="muted">Nothing matches these filters.</td></tr>
            }
          </tbody>
        </table>
        @if (pages() > 1) {
          <div class="pager">
            <button type="button" [disabled]="data.page <= 1" (click)="go(data.page - 1)">Previous</button>
            <span>Page {{ data.page }} of {{ pages() }}</span>
            <button type="button" [disabled]="data.page >= pages()" (click)="go(data.page + 1)">Next</button>
          </div>
        }
      </section>
    }
  `,
})
export class Findings {
  private readonly api = inject(Api);
  private readonly selection = inject(Selection);

  readonly statuses = STATUSES;
  readonly severities = SEVERITIES;
  readonly categories = CATEGORIES;
  readonly name = label;
  readonly where = location;

  readonly filters = signal<FindingFilters>({ status: 'open', severity: '', category: '', q: '', page: 1 });
  readonly page = signal<FindingPage | null>(null);
  readonly error = signal('');
  readonly pages = computed(() => {
    const data = this.page();
    return data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;
  });

  constructor() {
    effect(() => {
      this.selection.projectId();
      untracked(() => this.go(1));
    });
    effect((onCleanup) => {
      const project = this.selection.projectId();
      const filters = this.filters();
      this.error.set('');
      if (project === null) return this.page.set(null);
      // Cancelling the previous request stops a slow reply overwriting a newer one.
      const request = this.api.findings(project, filters).subscribe({
        next: (page) => this.page.set(page),
        error: (error: HttpErrorResponse) => {
          this.page.set(null);
          this.error.set(message(error));
        },
      });
      onCleanup(() => request.unsubscribe());
    });
  }

  set(key: 'status' | 'severity' | 'category' | 'q', event: Event): void {
    const value = (event.target as HTMLInputElement).value;
    this.filters.update((f) => ({ ...f, [key]: value, page: 1 }));
  }

  go(page: number): void {
    this.filters.update((f) => ({ ...f, page }));
  }
}
