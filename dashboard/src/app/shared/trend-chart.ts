import { DatePipe } from '@angular/common';
import { Component, computed, input, signal } from '@angular/core';

import { TrendPoint } from '../core/models';
import { niceMax, openTotal } from './format';

const WIDTH = 640;
const HEIGHT = 200;
const LEFT = 36;
const RIGHT = 12;
const TOP = 12;
const BOTTOM = 8;

/** Open findings after each scan. One series, so no legend. */
@Component({
  selector: 'app-trend-chart',
  imports: [DatePipe],
  template: `
    <svg [attr.viewBox]="'0 0 ' + width + ' ' + height" role="img" aria-label="Open findings after each scan"
         (mouseleave)="active.set(null)">
      @for (tick of ticks(); track tick.value) {
        <line class="grid" [attr.x1]="left" [attr.x2]="width - right" [attr.y1]="tick.y" [attr.y2]="tick.y" />
        <text [attr.x]="left - 8" [attr.y]="tick.y + 4" text-anchor="end">{{ tick.value }}</text>
      }
      <path class="line" [attr.d]="path()" />
      @if (selected(); as point) {
        <line class="cross" [attr.x1]="point.x" [attr.x2]="point.x" [attr.y1]="top" [attr.y2]="height - bottom" />
      }
      @for (point of dots(); track $index) {
        <circle class="dot" [attr.cx]="point.x" [attr.cy]="point.y" r="4" />
        <rect class="hit" [attr.x]="point.x - hitWidth() / 2" y="0" [attr.width]="hitWidth()" [attr.height]="height"
              tabindex="0" [attr.aria-label]="(point.at | date: 'medium') + ': ' + point.total + ' open'"
              (mouseenter)="active.set($index)" (focus)="active.set($index)" />
      }
    </svg>
    <p class="readout" aria-live="polite">
      @if (selected(); as point) {
        <strong>{{ point.total }} open</strong> · {{ point.at | date: 'medium' }} · {{ point.added }} new,
        {{ point.resolved }} resolved
        @if (point.status !== 'completed') { · <span class="warn">⚠ scan {{ point.status }}</span> }
      } @else {
        Hover or tab across the points for details.
      }
    </p>
  `,
  styles: `
    svg { width: 100%; height: auto; display: block; }
    text { fill: var(--text-secondary); font-size: 11px; font-variant-numeric: tabular-nums; }
    .grid { stroke: var(--grid); stroke-width: 1; }
    .cross { stroke: var(--axis); stroke-width: 1; }
    .line { fill: none; stroke: var(--series-1); stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; }
    .dot { fill: var(--series-1); stroke: var(--surface); stroke-width: 2; }
    .hit { fill: transparent; }
    .readout { min-height: 1.4em; margin: .5rem 0 0; color: var(--text-secondary); }
  `,
})
export class TrendChart {
  readonly points = input.required<TrendPoint[]>();
  readonly active = signal<number | null>(null);

  readonly width = WIDTH;
  readonly height = HEIGHT;
  readonly left = LEFT;
  readonly right = RIGHT;
  readonly top = TOP;
  readonly bottom = BOTTOM;

  private readonly max = computed(() => niceMax(Math.max(0, ...this.points().map((p) => openTotal(p.open_counts)))));

  readonly ticks = computed(() =>
    [0, 0.5, 1].map((share) => ({ value: share * this.max(), y: this.y(share * this.max()) })),
  );

  readonly dots = computed(() => {
    const points = this.points();
    const span = WIDTH - LEFT - RIGHT;
    return points.map((point, index) => {
      const total = openTotal(point.open_counts);
      return {
        x: points.length === 1 ? LEFT + span / 2 : LEFT + 8 + (index * (span - 16)) / (points.length - 1),
        y: this.y(total),
        total,
        at: point.started_at,
        added: point.new_count,
        resolved: point.resolved_count,
        status: point.status,
      };
    });
  });

  readonly path = computed(() => this.dots().map((p, i) => `${i ? 'L' : 'M'}${p.x},${p.y}`).join(''));
  readonly hitWidth = computed(() => Math.max(8, (WIDTH - LEFT - RIGHT) / Math.max(1, this.points().length)));
  readonly selected = computed(() => {
    const index = this.active();
    return index === null ? null : (this.dots()[index] ?? null);
  });

  private y(value: number): number {
    return TOP + (1 - value / this.max()) * (HEIGHT - TOP - BOTTOM);
  }
}
