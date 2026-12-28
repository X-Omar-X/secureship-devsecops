import { Routes } from '@angular/router';

import { FindingDetailPage } from './pages/finding-detail';
import { Findings } from './pages/findings';
import { Overview } from './pages/overview';
import { Scans } from './pages/scans';

export const routes: Routes = [
  { path: '', component: Overview, title: 'SecureShip · Overview' },
  { path: 'findings', component: Findings, title: 'SecureShip · Findings' },
  { path: 'findings/:id', component: FindingDetailPage, title: 'SecureShip · Finding' },
  { path: 'scans', component: Scans, title: 'SecureShip · Scans' },
  { path: '**', redirectTo: '' },
];
