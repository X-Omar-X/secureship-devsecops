import { Component, input } from '@angular/core';

@Component({
  selector: 'app-severity',
  template: `<span class="badge"><i class="dot" [class]="'dot sev-' + severity()"></i>{{ severity() }}</span>`,
})
export class SeverityBadge {
  readonly severity = input.required<string>();
}
