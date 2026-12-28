import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';

import { App } from './app';
import { Api } from './core/api';
import { Auth, authInterceptor } from './core/auth';
import { BarList } from './shared/bar-list';
import { location, niceMax, openTotal } from './shared/format';

describe('SecureShip dashboard', () => {
  let http: HttpTestingController;

  beforeEach(() => {
    sessionStorage.clear();
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        provideHttpClient(withInterceptors([authInterceptor])),
        provideHttpClientTesting(),
      ],
    });
    http = TestBed.inject(HttpTestingController);
  });

  it('asks for a token and calls nothing before sign-in', async () => {
    const fixture = TestBed.createComponent(App);
    await fixture.whenStable();
    expect(fixture.nativeElement.querySelector('input[type=password]')).toBeTruthy();
    http.verify();
  });

  it('sends the token only to the API', () => {
    TestBed.inject(Auth).signIn('secret-token');
    TestBed.inject(Api).projects().subscribe();
    TestBed.inject(HttpClient).get('https://example.com/x').subscribe();
    expect(http.expectOne('/api/projects').request.headers.get('Authorization')).toBe('Bearer secret-token');
    expect(http.expectOne('https://example.com/x').request.headers.has('Authorization')).toBe(false);
  });

  it('signs out when the API rejects the token', () => {
    const auth = TestBed.inject(Auth);
    auth.signIn('wrong');
    TestBed.inject(Api).projects().subscribe({ error: () => undefined });
    http.expectOne('/api/projects').flush({}, { status: 401, statusText: 'Unauthorized' });
    expect(auth.token()).toBe('');
    expect(auth.rejected()).toBe(true);
  });

  it('omits empty filters', () => {
    TestBed.inject(Api).findings(3, { status: 'open', severity: '', category: '', q: '', page: 2 }).subscribe();
    const request = http.expectOne((r) => r.url === '/api/projects/3/findings').request;
    expect(request.params.keys().sort()).toEqual(['page', 'status']);
  });

  it('orders severity bars from critical down', async () => {
    const fixture = TestBed.createComponent(BarList);
    fixture.componentRef.setInput('counts', { high: 1, info: 0, critical: 2, low: 3 });
    fixture.componentRef.setInput('bySeverity', true);
    await fixture.whenStable();
    const names = [...fixture.nativeElement.querySelectorAll('.name')].map((e: Element) => e.textContent);
    expect(names).toEqual(['Critical', 'High', 'Low', 'Info']);
  });

  it('formats values', () => {
    expect(location({ file_path: 'a.py', line_number: 4 })).toBe('a.py:4');
    expect(location({ file_path: null, line_number: null })).toBe('—');
    expect(openTotal({ high: 2, low: 3 })).toBe(5);
    expect([niceMax(0), niceMax(7), niceMax(109)]).toEqual([4, 8, 200]);
  });
});
