import { Component, effect, inject, untracked } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';

import { Selection } from './core/api';
import { Auth } from './core/auth';

@Component({
  selector: 'app-root',
  imports: [RouterOutlet, RouterLink, RouterLinkActive],
  template: `
    <header>
      <h1>SecureShip</h1>
      @if (auth.token()) {
        <nav>
          <a routerLink="/" routerLinkActive="active" [routerLinkActiveOptions]="{ exact: true }">Overview</a>
          <a routerLink="/findings" routerLinkActive="active">Findings</a>
          <a routerLink="/scans" routerLinkActive="active">Scans</a>
        </nav>
        <label class="project">Project
          <select (change)="choose($event)">
            @for (p of selection.projects(); track p.id) {
              <option [value]="p.id" [selected]="p.id === selection.projectId()">{{ p.name }} ({{ p.open_findings }})</option>
            }
          </select>
        </label>
        <button type="button" (click)="auth.signOut()">Sign out</button>
      }
    </header>
    <main>
      @if (!auth.token()) {
        <form class="card signin" (submit)="signIn($event, token.value)">
          <h2>Sign in</h2>
          @if (auth.rejected()) { <p class="notice" role="alert">That token was rejected.</p> }
          <label>API token <input #token type="password" autocomplete="off" required /></label>
          <button type="submit">Continue</button>
          <p class="muted">The value of SECURESHIP_API_TOKEN on the server.</p>
        </form>
      } @else {
        @if (selection.error()) { <p class="notice" role="alert">{{ selection.error() }}</p> }
        @if (selection.loaded() && !selection.error() && !selection.projects().length) {
          <p class="notice">No scans yet. Import a report on the <a routerLink="/scans">Scans</a> page.</p>
        }
        <router-outlet />
      }
    </main>
  `,
})
export class App {
  readonly auth = inject(Auth);
  readonly selection = inject(Selection);

  constructor() {
    effect(() => {
      const signedIn = !!this.auth.token();
      untracked(() => (signedIn ? this.selection.reload() : this.selection.reset()));
    });
  }

  signIn(event: Event, token: string): void {
    event.preventDefault();
    if (token.trim()) this.auth.signIn(token.trim());
  }

  choose(event: Event): void {
    this.selection.projectId.set(Number((event.target as HTMLSelectElement).value));
  }
}
