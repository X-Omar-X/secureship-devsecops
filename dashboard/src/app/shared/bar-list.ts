import { Component, computed, input } from '@angular/core';

import { SEVERITIES } from '../core/models';
import { label } from './format';

/** Horizontal bars with a text label and value per row: never colour alone. */
@Component({
  selector: 'app-bar-list',
  template: `
    <ul>
      @for (row of rows(); track row.key) {
        <li [title]="row.name + ': ' + row.value">
          <span class="name">{{ row.name }}</span>
          <span class="track"><span [class]="'bar ' + row.css" [style.width.%]="row.width"></span></span>
          <span class="value">{{ row.value }}</span>
        </li>
      }
    </ul>
  `,
  styles: `
    ul { list-style: none; margin: 0; padding: 0; }
    li { display: grid; grid-template-columns: 8rem 1fr 3rem; gap: .75rem; align-items: center; padding: .3rem 0; }
    li:hover { background: var(--hover); }
    .name { color: var(--text-secondary); }
    .track { height: 12px; }
    .bar { display: block; height: 100%; border-radius: 0 4px 4px 0; }
    /* :where keeps specificity low so severity colours can override. */
    :where(.bar) { background: var(--series-1); }
    .value { text-align: right; font-variant-numeric: tabular-nums; }
  `,
})
export class BarList {
  readonly counts = input.required<Record<string, number>>();
  /** Colour bars by severity; otherwise all bars use one hue. */
  readonly bySeverity = input(false);

  readonly rows = computed(() => {
    const entries = Object.entries(this.counts());
    if (this.bySeverity()) {
      // JSON objects arrive with sorted keys: restore the severity order.
      const rank = (key: string) => SEVERITIES.findIndex((s) => s === key);
      entries.sort(([a], [b]) => rank(a) - rank(b));
    }
    const max = Math.max(1, ...entries.map(([, value]) => value));
    return entries.map(([key, value]) => ({
      key,
      value,
      name: label(key),
      width: (value / max) * 100,
      css: this.bySeverity() ? `sev-${key}` : '',
    }));
  });
}
