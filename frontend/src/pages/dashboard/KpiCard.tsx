import type { ReactNode } from 'react';
import { cx } from '../../lib/format';

export interface KpiCardProps {
  label: string;
  value: string;
  unit?: string;
  valueClassName?: string;
  badge?: ReactNode;
  children?: ReactNode;
}

export function KpiCard({ label, value, unit, valueClassName, badge, children }: KpiCardProps) {
  return (
    <section className="kpi-card panel flex flex-col gap-3 p-5">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-[13px] font-medium text-ink-muted">{label}</h2>
        {badge}
      </div>
      <div className="flex items-baseline gap-1.5">
        <span
          className={cx(
            'mono text-[30px] font-semibold leading-none tracking-tight',
            valueClassName ?? 'text-ink',
          )}
        >
          {value}
        </span>
        {unit ? <span className="mono text-[12px] text-ink-faint">{unit}</span> : null}
      </div>
      {children ? <div className="mt-auto">{children}</div> : null}
    </section>
  );
}
