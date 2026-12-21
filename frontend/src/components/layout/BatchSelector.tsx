import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, ChevronDown, RefreshCw } from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { BATCH_MODE_LABELS, BATCH_STATUS_META } from '../../lib/batch';
import { cx, formatCount, formatUtcCompact } from '../../lib/format';

export function BatchSelector() {
  const { selectedBatchId, setSelectedBatchId, batches, batchesLoading, refreshBatches, openClearBatchesModal } = useSoc();
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);

  const selected = useMemo(
    () => batches.find((batch) => batch.batch_id === selectedBatchId) ?? null,
    [batches, selectedBatchId],
  );

  const totals = useMemo(
    () =>
      batches.reduce(
        (acc, batch) => ({
          events: acc.events + batch.total_events,
          alerts: acc.alerts + batch.total_alerts,
        }),
        { events: 0, alerts: 0 },
      ),
    [batches],
  );

  useEffect(() => {
    if (!open) return;
    const items = () =>
      Array.from(menuRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitemradio"], [role="menuitem"]') ?? []);

    const rafId = window.requestAnimationFrame(() => {
      const list = items();
      const checkedItem = list.find((el) => el.getAttribute('aria-checked') === 'true');
      (checkedItem ?? list[0])?.focus();
    });

    const onPointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
        return;
      }
      const list = items();
      if (list.length === 0) return;
      const currentIdx = list.indexOf(document.activeElement as HTMLButtonElement);
      if (event.key === 'ArrowDown') {
        event.preventDefault();
        list[(currentIdx + 1) % list.length]?.focus();
      } else if (event.key === 'ArrowUp') {
        event.preventDefault();
        list[(currentIdx - 1 + list.length) % list.length]?.focus();
      } else if (event.key === 'Home') {
        event.preventDefault();
        list[0]?.focus();
      } else if (event.key === 'End') {
        event.preventDefault();
        list[list.length - 1]?.focus();
      }
    };

    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      window.cancelAnimationFrame(rafId);
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  const triggerLabel = selected ? selected.name : '全部批次';
  const triggerTitle = selected
    ? `${selected.name} · 事件 ${formatCount(selected.total_events)} · 告警 ${formatCount(selected.total_alerts)}`
    : `全部批次（共 ${batches.length} 个）· 事件 ${formatCount(totals.events)} · 告警 ${formatCount(totals.alerts)}`;

  const select = (batchId: string | null) => {
    setSelectedBatchId(batchId);
    setOpen(false);
    triggerRef.current?.focus();
  };

  return (
    <div ref={containerRef} className="relative flex items-center gap-1">
      <button
        ref={triggerRef}
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-haspopup="menu"
        aria-expanded={open}
        title={triggerTitle}
        className="flex max-w-[110px] items-center gap-1 rounded border border-line bg-surface px-2 py-1 text-[12px] text-ink transition-colors hover:border-line-strong sm:max-w-[165px] 2xl:max-w-[230px]"
      >
        <span className="truncate">{triggerLabel}</span>
        <ChevronDown
          className={cx(
            'h-3 w-3 shrink-0 text-ink-faint transition-transform',
            open && 'rotate-180',
          )}
          aria-hidden="true"
        />
      </button>

      <button
        type="button"
        onClick={() => void refreshBatches()}
        className="hidden rounded p-1 text-ink-faint transition-colors hover:text-ink sm:inline-flex"
        aria-label="刷新批次列表"
        title="刷新批次列表（GET /api/v1/batches）"
      >
        <RefreshCw
          className={cx('h-3.5 w-3.5', batchesLoading && 'animate-spin')}
          aria-hidden="true"
        />
      </button>

      {open ? (
        <div
          ref={menuRef}
          className="batch-menu fixed inset-x-3 top-14 z-30 overflow-hidden rounded-md border border-line-strong bg-surface-raised sm:absolute sm:inset-x-auto sm:right-0 sm:top-full sm:mt-1 sm:w-[360px]"
          role="menu"
          aria-label="分析批次"
        >
          <div className="flex items-center justify-between border-b border-line px-3 py-2">
            <span className="text-[11px] font-medium text-ink-muted">选择观察批次</span>
            <span className="mono ml-auto text-[11px] text-ink-faint">
              {batchesLoading ? '刷新中…' : `${batches.length} 个批次`}
            </span>
            {batches.length > 0 && (
              <button
                type="button"
                role="menuitem"
                className="ml-3 text-[11px] text-ink-muted transition-colors hover:text-fg-critical"
                onClick={() => {
                  setOpen(false);
                  triggerRef.current?.focus();
                  openClearBatchesModal();
                }}
              >
                清空
              </button>
            )}
          </div>

          <div className="max-h-[320px] overflow-y-auto">
            <button
              type="button"
              role="menuitemradio"
              aria-checked={selectedBatchId === null}
              onClick={() => select(null)}
              className={cx(
                'flex w-full flex-col gap-1 border-b border-line px-3 py-2 text-left transition-colors',
                selectedBatchId === null ? 'bg-surface' : 'hover:bg-surface/60',
              )}
            >
              <div className="flex items-center gap-2">
                <span className="truncate text-[12px] text-ink">全部批次</span>
                {selectedBatchId === null ? (
                  <span className="mono ml-auto shrink-0 text-[11px] text-info">当前</span>
                ) : null}
              </div>
              <div className="mono flex items-center gap-3 text-[11px] text-ink-muted">
                <span>事件 {formatCount(totals.events)}</span>
                <span>告警 {formatCount(totals.alerts)}</span>
                <span className="ml-auto text-ink-faint">{batches.length} 个</span>
              </div>
            </button>

            {batches.length === 0 ? (
              <div className="px-3 py-4">
                <p className="text-[12px] text-ink-muted">
                  {batchesLoading ? '正在读取批次列表…' : '暂无历史批次'}
                </p>
                {!batchesLoading ? (
                  <Link
                    to="/ingest"
                    onClick={() => setOpen(false)}
                    className="mt-2 inline-flex items-center gap-1 text-[11px] text-info hover:underline"
                  >
                    前往日志接入与回放
                    <ArrowRight className="h-3 w-3" aria-hidden="true" />
                  </Link>
                ) : null}
              </div>
            ) : (
              batches.map((batch) => {
                const isSelected = batch.batch_id === selectedBatchId;
                const status = BATCH_STATUS_META[batch.status];
                return (
                  <button
                    key={batch.batch_id}
                    type="button"
                    role="menuitemradio"
                    aria-checked={isSelected}
                    onClick={() => select(batch.batch_id)}
                    title={batch.batch_id}
                    className={cx(
                      'flex w-full flex-col gap-1 border-b border-line px-3 py-2 text-left transition-colors last:border-b-0',
                      isSelected ? 'bg-surface' : 'hover:bg-surface/60',
                    )}
                  >
                    <div className="flex items-center gap-2">
                      <span
                        className={cx('h-1.5 w-1.5 shrink-0 rounded-full', status.dot)}
                        title={status.label}
                        aria-hidden="true"
                      />
                      <span className="truncate text-[12px] text-ink">{batch.name}</span>
                      {isSelected ? (
                        <span className="mono ml-auto shrink-0 text-[11px] text-info">当前</span>
                      ) : null}
                      <span
                        className={cx(
                          'mono shrink-0 text-[11px] text-ink-faint',
                          !isSelected && 'ml-auto',
                        )}
                      >
                        {BATCH_MODE_LABELS[batch.mode]}
                      </span>
                    </div>
                    <div className="mono flex items-center gap-3 pl-3.5 text-[11px] text-ink-muted">
                      <span className="text-ink-faint">{batch.batch_id.slice(0, 8)}</span>
                      <span>事件 {formatCount(batch.total_events)}</span>
                      <span>告警 {formatCount(batch.total_alerts)}</span>
                      <span className="ml-auto text-ink-faint" title="UTC 创建时间">
                        {formatUtcCompact(batch.created_at)}
                      </span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
