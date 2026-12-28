import { DatePipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { Component, effect, inject, input, signal } from '@angular/core';
import { RouterLink } from '@angular/router';

import { Api, Selection, message } from '../core/api';
import { FindingDetail, Status } from '../core/models';
import { label, location } from '../shared/format';
import { SeverityBadge } from '../shared/severity-badge';

@Component({
  selector: 'app-finding-detail',
  imports: [SeverityBadge, RouterLink, DatePipe],
  template: `
    <a routerLink="/findings">← All findings</a>
    @if (error()) { <p class="notice" role="alert">{{ error() }}</p> }
    @if (finding(); as f) {
      <section class="card">
        <h2>{{ f.title }}</h2>
        <p><app-severity [severity]="f.severity" /> · {{ f.priority }} · risk {{ f.risk_score }} · {{ name(f.status) }}</p>
        <dl>
          <dt>Location</dt><dd class="path">{{ where(f) }}</dd>
          <dt>Detected by</dt><dd>{{ f.detected_by.join(', ') }}</dd>
          <dt>Identifier</dt><dd>{{ f.vulnerability_id ?? '—' }} {{ f.aliases.join(', ') }}</dd>
          @if (f.affected_package) {
            <dt>Package</dt><dd>{{ f.affected_package }} {{ f.affected_version }}</dd>
            <dt>Fixed in</dt><dd>{{ f.fixed_version ?? 'no fixed version reported' }}</dd>
          }
          <dt>Severity set by</dt>
          <dd>{{ f.severity_source === 'secureship_policy' ? 'SecureShip policy' : f.severity_source === 'scanner' ? 'the scanner' : 'not rated by the scanner' }}</dd>
          <dt>First seen</dt><dd>{{ f.first_seen | date: 'medium' }}</dd>
          <dt>Last seen</dt><dd>{{ f.last_seen | date: 'medium' }}</dd>
        </dl>
        @if (f.remediation) { <h3>Remediation</h3><p>{{ f.remediation }}</p> }
        @if (f.description) { <h3>Description</h3><p class="prose">{{ f.description }}</p> }
        <h3>Why this score</h3>
        <ul>@for (factor of f.risk_factors; track factor) { <li>{{ factor }}</li> }</ul>
        @if (f.references.length) {
          <h3>References</h3>
          <ul>
            @for (url of f.references; track url) {
              <li><a [href]="url" target="_blank" rel="noopener noreferrer">{{ url }}</a></li>
            }
          </ul>
        }
      </section>
      <section class="card">
        <h2>Triage</h2>
        <label>Reason (required to silence a finding)
          <textarea rows="2" maxlength="1000" [value]="note()" (input)="setNote($event)"></textarea>
        </label>
        <div class="actions">
          <button type="button" [disabled]="busy() || !note().trim()" (click)="triage('accepted_risk')">Accept risk</button>
          <button type="button" [disabled]="busy() || !note().trim()" (click)="triage('false_positive')">False positive</button>
          <button type="button" [disabled]="busy() || f.status === 'open'" (click)="triage('open')">Reopen</button>
        </div>
      </section>
      <section class="card">
        <h2>History</h2>
        <ul>
          @for (event of f.history; track $index) {
            <li>{{ event.at | date: 'medium' }} — {{ name(event.kind) }} @if (event.note) { ({{ event.note }}) }</li>
          }
        </ul>
      </section>
    }
  `,
})
export class FindingDetailPage {
  /** Bound from the route parameter. */
  readonly id = input.required<string>();
  private readonly api = inject(Api);
  private readonly selection = inject(Selection);

  readonly finding = signal<FindingDetail | null>(null);
  readonly error = signal('');
  readonly note = signal('');
  readonly busy = signal(false);
  readonly name = label;
  readonly where = location;

  constructor() {
    effect(() => this.load(Number(this.id())));
  }

  setNote(event: Event): void {
    this.note.set((event.target as HTMLTextAreaElement).value);
  }

  triage(status: Status): void {
    const id = Number(this.id());
    this.busy.set(true);
    this.api.triage(id, status, this.note().trim()).subscribe({
      next: () => {
        this.busy.set(false);
        this.note.set('');
        this.load(id);
        this.selection.reload();
      },
      error: (error: HttpErrorResponse) => {
        this.busy.set(false);
        this.error.set(message(error));
      },
    });
  }

  private load(id: number): void {
    this.error.set('');
    this.api.finding(id).subscribe({
      next: (finding) => this.finding.set(finding),
      error: (error: HttpErrorResponse) => this.error.set(message(error)),
    });
  }
}
