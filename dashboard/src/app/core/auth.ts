import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { Injectable, inject, signal } from '@angular/core';
import { catchError, throwError } from 'rxjs';

const KEY = 'secureship.token';

/** The API token lives in sessionStorage: it is forgotten when the tab closes. */
@Injectable({ providedIn: 'root' })
export class Auth {
  readonly token = signal(read());
  readonly rejected = signal(false);

  signIn(token: string): void {
    this.rejected.set(false);
    this.token.set(token);
    write(token);
  }

  signOut(rejected = false): void {
    this.rejected.set(rejected);
    this.token.set('');
    write('');
  }
}

function read(): string {
  try {
    return sessionStorage.getItem(KEY) ?? '';
  } catch {
    return '';
  }
}

function write(token: string): void {
  try {
    if (token) sessionStorage.setItem(KEY, token);
    else sessionStorage.removeItem(KEY);
  } catch {
    // Storage blocked: the token stays in memory only.
  }
}

export const authInterceptor: HttpInterceptorFn = (request, next) => {
  const auth = inject(Auth);
  // Only ever send the token to our own API.
  if (!request.url.startsWith('/api/') || !auth.token()) return next(request);
  return next(request.clone({ setHeaders: { Authorization: `Bearer ${auth.token()}` } })).pipe(
    catchError((error: HttpErrorResponse) => {
      if (error.status === 401) auth.signOut(true);
      return throwError(() => error);
    }),
  );
};
