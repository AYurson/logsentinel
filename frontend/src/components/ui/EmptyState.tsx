import type { ReactNode } from 'react';
import { cx } from '../../lib/format';

export interface EmptyStateProps {
  icon?: ReactNode;
  title: string;
  description?: string;
  action?: ReactNode;
  className?: string;
}

export function EmptyState({ icon, title, description, action, className }: EmptyStateProps) {
  return (
    <div className={cx('mx-auto flex max-w-md flex-col items-center gap-2 text-center', className)}>
      {icon}
      <p className="display-title text-[12px] font-medium text-ink-muted">{title}</p>
      {description ? (
        <p className="text-[11px] leading-relaxed text-ink-faint">{description}</p>
      ) : null}
      {action ? <div className="mt-1">{action}</div> : null}
    </div>
  );
}
