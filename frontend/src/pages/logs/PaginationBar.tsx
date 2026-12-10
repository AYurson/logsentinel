import { useId, useState } from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { cx, formatCount } from '../../lib/format';

export const PAGE_SIZES = [20, 50, 100] as const;

function buildPageList(current: number, totalPages: number): (number | 'gap')[] {
  if (totalPages <= 7) {
    return Array.from({ length: totalPages }, (_, index) => index + 1);
  }
  const wanted = [1, totalPages, current - 1, current, current + 1].filter(
    (page) => page >= 1 && page <= totalPages,
  );
  const sorted = Array.from(new Set(wanted)).sort((a, b) => a - b);
  const result: (number | 'gap')[] = [];
  let previous = 0;
  for (const page of sorted) {
    if (previous && page - previous > 1) result.push('gap');
    result.push(page);
    previous = page;
  }
  return result;
}

export interface PaginationBarProps {
  page: number;
  pageSize: number;
  total: number;
  disabled: boolean;
  onPageChange: (page: number) => void;
  onPageSizeChange: (pageSize: number) => void;
}

export function PaginationBar({
  page,
  pageSize,
  total,
  disabled,
  onPageChange,
  onPageSizeChange,
}: PaginationBarProps) {
  const jumpId = useId();
  const [jump, setJump] = useState('');
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const from = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const to = Math.min(total, page * pageSize);
  const pages = buildPageList(Math.min(page, totalPages), totalPages);

  const commitJump = () => {
    const text = jump.trim();
    if (!/^\d+$/.test(text)) return;
    const target = Math.min(Math.max(Number.parseInt(text, 10), 1), totalPages);
    onPageChange(target);
    setJump('');
  };

  return (
    <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-t border-line px-3 py-2">
      <div className="flex flex-wrap items-center gap-3">
        <p className="mono text-[11px] text-ink-muted">
          第 {formatCount(from)}–{formatCount(to)} 条 / 共 {formatCount(total)} 条
        </p>
        <div className="flex items-center gap-1" role="group" aria-label="页大小">
          <span className="text-[11px] text-ink-faint">每页</span>
          {PAGE_SIZES.map((size) => (
            <button
              key={size}
              type="button"
              disabled={disabled}
              aria-pressed={size === pageSize}
              onClick={() => onPageSizeChange(size)}
              className={cx('btn px-2 py-1', size === pageSize && 'btn-active')}
            >
              {size}
            </button>
          ))}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <nav className="flex flex-wrap items-center gap-1" aria-label="分页导航">
          <button
            type="button"
            className="btn px-2 py-1"
            disabled={disabled || page <= 1}
            onClick={() => onPageChange(page - 1)}
            aria-label="上一页"
          >
            <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
            上一页
          </button>
          {pages.map((item, index) =>
            item === 'gap' ? (
              <span key={`gap-${index}`} className="mono px-1 text-[11px] text-ink-faint" aria-hidden="true">
                …
              </span>
            ) : (
              <button
                key={item}
                type="button"
                disabled={disabled}
                aria-current={item === page ? 'page' : undefined}
                onClick={() => onPageChange(item)}
                className={cx('btn mono px-2 py-1', item === page && 'btn-active')}
              >
                {item}
              </button>
            ),
          )}
          <button
            type="button"
            className="btn px-2 py-1"
            disabled={disabled || page >= totalPages}
            onClick={() => onPageChange(page + 1)}
            aria-label="下一页"
          >
            下一页
            <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </nav>

        <div className="flex items-center gap-1.5">
          <label htmlFor={jumpId} className="text-[11px] text-ink-faint">
            跳转
          </label>
          <input
            id={jumpId}
            type="text"
            inputMode="numeric"
            value={jump}
            disabled={disabled}
            onChange={(event) => setJump(event.target.value.replace(/[^\d]/g, '').slice(0, 6))}
            onKeyDown={(event) => {
              if (event.key === 'Enter') {
                event.preventDefault();
                commitJump();
              }
            }}
            placeholder={String(Math.min(page, totalPages))}
            aria-label={`跳转到指定页（共 ${totalPages} 页）`}
            className="field mono w-14 px-2 py-1 text-center text-[12px]"
          />
          <span className="mono text-[11px] text-ink-faint">/ {formatCount(totalPages)}</span>
          <button
            type="button"
            className="btn px-2 py-1"
            disabled={disabled || jump.trim() === ''}
            onClick={commitJump}
          >
            前往
          </button>
        </div>
      </div>
    </div>
  );
}
