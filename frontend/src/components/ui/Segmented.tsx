import { Loader2 } from 'lucide-react';
import { cx } from '../../lib/format';

export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  title?: string;
  dot?: string;
}

export interface SegmentedProps<T extends string> {
  label?: string;
  options: readonly SegmentedOption<T>[];
  value: T;
  onChange: (value: T) => void;
  disabledValue?: boolean;
  loadingValue?: T | null;
  size?: 'sm' | 'md';
  ariaLabel?: string;
  /** 标签在窄屏隐藏于视觉（仍保留读屏可用），或始终可见 */
  compactLabelOnMobile?: boolean;
  className?: string;
}

export function Segmented<T extends string>({
  label,
  options,
  value,
  onChange,
  disabledValue = false,
  loadingValue = null,
  size = 'md',
  ariaLabel,
  compactLabelOnMobile = false,
  className,
}: SegmentedProps<T>) {
  return (
    <div className={cx('flex max-w-full items-center gap-1.5', className)}>
      {label ? (
        <span
          className={cx(
            'shrink-0 text-[11px] text-ink-faint',
            compactLabelOnMobile ? 'sr-only sm:not-sr-only' : '',
          )}
        >
          {label}
        </span>
      ) : null}
      <div
        className="segmented inline-flex max-w-full items-center gap-0.5 overflow-x-auto rounded-md border border-line bg-canvas p-0.5"
        role="group"
        aria-label={ariaLabel ?? (label ? `${label}筛选` : undefined)}
      >
        {options.map((option) => {
          const active = option.value === value;
          const busy = loadingValue === option.value;
          return (
            <button
              key={option.value}
              type="button"
              aria-pressed={active}
              disabled={disabledValue}
              title={option.title}
              onClick={() => onChange(option.value)}
              className={cx(
                'inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded px-2 py-1 leading-none transition-colors disabled:cursor-not-allowed',
                size === 'sm' ? 'text-[11px]' : 'text-[12px]',
                active
                  ? 'bg-surface-raised text-ink ring-1 ring-inset ring-line-strong'
                  : 'text-ink-muted hover:bg-surface-raised hover:text-ink disabled:opacity-50',
              )}
            >
              {busy ? (
                <Loader2 className="h-3 w-3 shrink-0 animate-spin" aria-hidden="true" />
              ) : option.dot ? (
                <span className={cx('h-1.5 w-1.5 shrink-0 rounded-full', option.dot)} aria-hidden="true" />
              ) : null}
              {option.label}
            </button>
          );
        })}
      </div>
    </div>
  );
}
