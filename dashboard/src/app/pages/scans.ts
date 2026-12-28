import { DatePipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { Component, effect, inject, signal } from '@angular/core';

import { Api, Selection, message } from '../core/api';
import { Scan } from '../core/models';
import { label } from '../shared/format';

@Component({
  selector: 'app-scans',
  imports: [DatePipe],
  template: `
    <section class="card">
      <h2>Import a report</h2>
      <label>JSON report written by <code>python -m scanner.cli --output report.json</code>
        <input type="file" accept="application/json,.json" (change)="upload($event)" />
      </label>
      @if (status()) { <p role="status">{{ status() }}</p> }
    </section>
    @if (error()) { <p class="notice" role="alert">{{ error() }}</p> }
    <section class="card">
      <h2>Scan history</h2>
      <table>
        <thead><tr><th>Scan</th><th>Status</th><th>Scanners</th><th class="num">New</th><th class="num">Resolved</th></tr></thead>
        <tbody>
          @for (scan of scans(); track scan.id) {
            <tr>
              <td>{{ scan.started_at | date: 'medium' }}</td>
              <td>{{ scan.status === 'completed' ? '✓' : '⚠' }} {{ scan.status }}</td>
              <td>
                @for (entry of entries(scan); track entry[0]) {
                  <div>{{ entry[0] }}: {{ name(entry[1].status) }} <span class="muted">{{ entry[1].message }}</span></div>
                }
              </td>
              <td class="num">{{ scan.new_count }}</td>
              <td class="num">{{ scan.resolved_count }}</td>
            </tr>
          } @empty {
            <tr><td colspan="5" class="muted">No scans recorded yet.</td></tr>
          }
        </tbody>
      </table>
    </section>
  `,
})
export class Scans {
  private readonly api = inject(Api);
  private readonly selection = inject(Selection);
  readonly scans = signal<Scan[]>([]);
  readonly error = signal('');
  readonly status = signal('');
  readonly name = label;
  readonly entries = (scan: Scan) => Object.entries(scan.scanners);

  constructor() {
    effect((onCleanup) => {
      const project = this.selection.projectId();
      this.scans.set([]);
      if (project === null) return;
      const request = this.api.scans(project).subscribe({
        next: (scans) => this.scans.set(scans),
        error: (error: HttpErrorResponse) => this.error.set(message(error)),
      });
      onCleanup(() => request.unsubscribe());
    });
  }

  async upload(event: Event): Promise<void> {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    this.error.set('');
    this.status.set('');
    let report: unknown;
    try {
      report = JSON.parse((await file.text()).replace(/^\uFEFF/, ''));
    } catch {
      this.error.set('That file is not valid JSON.');
      return;
    }
    this.api.importReport(report).subscribe({
      next: (scan) => {
        this.status.set(`Imported: ${scan.new_count} new, ${scan.resolved_count} resolved.`);
        this.selection.reload(scan.project_id);
        this.api.scans(scan.project_id).subscribe((scans) => this.scans.set(scans));
      },
      error: (error: HttpErrorResponse) => this.error.set(message(error)),
    });
  }
}
