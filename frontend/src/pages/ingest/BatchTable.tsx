import { useState } from 'react';
import { Loader2, RefreshCw, Trash2 } from 'lucide-react';
import { BATCH_MODE_LABELS, BATCH_STATUS_META } from '../../lib/batch';
import { downloadReport } from '../../lib/export';
import { cx, describeError, formatCount, formatUtcCompact } from '../../lib/format';
import type { BatchSummary, ReportFormat } from '../../types/api';

export interface BatchTableProps {
  batches: BatchSummary[];
  batchesLoading: boolean;
  selectedBatchId: string | null;
  pendingDeleteId: string | null;
  deletingId: string | null;
  batchError: string | null;
  onSelectBatch: (batchId: string | null) => void;
  onClear: () => void;
  onRefresh: () => void;
  onViewLogs: (batchId: string) => void;
  onRequestDelete: (batchId: string | null) => void;
  onConfirmDelete: (batchId: string) => void;
}

export function BatchTable({
  batches,
  batchesLoading,
  selectedBatchId,
  pendingDeleteId,
  deletingId,
  batchError,
  onSelectBatch,
  onClear,
  onRefresh,
  onViewLogs,
  onRequestDelete,
  onConfirmDelete,
}: BatchTableProps) {
  const [exportingKey, setExportingKey] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const handleExport = async (batchId: string, format: ReportFormat) => {
    const key = `${batchId}:${format}`;
    setExportingKey(key);
    setExportError(null);
    try {
      await downloadReport({ format, batch_id: batchId });
    } catch (cause) {
      setExportError(describeError(cause, '导出报告失败'));
    } finally {
      setExportingKey(null);
    }
  };

  const renderActions = (batch: BatchSummary, isSelected: boolean, isConfirming: boolean) => {
    if (isConfirming) {
      return (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-ink-muted">确认删除？</span>
          <button
            type="button"
            className="btn border-security-critical/40 px-2 py-1 text-[11px] text-fg-critical"
            onClick={() => onConfirmDelete(batch.batch_id)}
            disabled={deletingId === batch.batch_id}
          >
            {deletingId === batch.batch_id ? '删除中…' : '确认删除'}
          </button>
          <button
            type="button"
            className="btn px-2 py-1 text-[11px]"
            onClick={() => onRequestDelete(null)}
            disabled={deletingId === batch.batch_id}
          >
            取消
          </button>
        </div>
      );
    }

    const mdKey = `${batch.batch_id}:markdown`;
    const htmlKey = `${batch.batch_id}:html`;

    return (
      <div className="flex flex-wrap items-center gap-1">
        <button
          type="button"
          className={cx('btn px-2 py-1 text-[11px]', isSelected && 'btn-active')}
          onClick={() => onSelectBatch(batch.batch_id)}
          disabled={isSelected}
        >
          {isSelected ? '当前观察' : '设为当前'}
        </button>
        <button
          type="button"
          className="btn px-2 py-1 text-[11px]"
          onClick={() => onViewLogs(batch.batch_id)}
          title="切换至该批次并跳转到原始日志检索"
        >
          查看日志
        </button>
        <button
          type="button"
          className="btn px-2 py-1 text-[11px]"
          disabled={exportingKey !== null}
          onClick={() => void handleExport(batch.batch_id, 'markdown')}
          title="导出该批次的 Markdown 审计报告"
        >
          {exportingKey === mdKey ? <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" /> : null}
          MD
        </button>
        <button
          type="button"
          className="btn px-2 py-1 text-[11px]"
          disabled={exportingKey !== null}
          onClick={() => void handleExport(batch.batch_id, 'html')}
          title="导出该批次的 HTML 审计报告"
        >
          {exportingKey === htmlKey ? <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" /> : null}
          HTML
        </button>
        <button
          type="button"
          className="btn px-2 py-1 text-[11px]"
          onClick={() => onRequestDelete(batch.batch_id)}
          aria-label={`删除批次 ${batch.name}`}
          title={`删除批次 ${batch.name}`}
        >
          <Trash2 className="h-3 w-3" aria-hidden="true" />
          删除
        </button>
      </div>
    );
  };

  return (
    <section className="panel">
      <div className="panel-head flex-wrap">
        <div className="min-w-0">
          <h2 className="panel-title">历史分析批次</h2>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <button
            type="button"
            className="btn"
            onClick={() => onSelectBatch(null)}
            disabled={selectedBatchId === null}
          >
            全部批次
          </button>
          <button
            type="button"
            className="btn"
            onClick={onRefresh}
            disabled={batchesLoading}
          >
            <RefreshCw
              className={cx('h-3.5 w-3.5', batchesLoading && 'animate-spin')}
              aria-hidden="true"
            />
            刷新
          </button>
          <button
            type="button"
            className="btn hover:text-fg-critical"
            onClick={onClear}
            disabled={batches.length === 0 || deletingId !== null}
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
            清空批次
          </button>
        </div>
      </div>

      {batchError || exportError ? (
        <p role="alert" className="border-b border-line px-4 py-2 text-[11px] text-fg-critical">
          {batchError ?? exportError}
        </p>
      ) : null}

      {batches.length === 0 ? (
        <div className="px-4 py-12 text-center">
          <p className="text-[12px] text-ink-muted">
            {batchesLoading ? '正在读取批次列表…' : '暂无历史批次'}
          </p>
          <p className="mt-1 text-[11px] text-ink-faint">
            启动剧本回放或上传日志后，批次会出现在这里
          </p>
        </div>
      ) : (
        <>
          {/* 桌面端结构化表格（自适配容器宽度，无需横向滚动即可展示完整删除按钮） */}
          <div className="hidden overflow-x-auto md:block">
            <table className="w-full border-collapse">
              <thead>
                <tr className="border-b border-line">
                  <th className="table-head">批次</th>
                  <th className="table-head">来源 / 平台</th>
                  <th className="table-head">状态</th>
                  <th className="table-head text-right">事件</th>
                  <th className="table-head text-right">告警</th>
                  <th className="table-head text-right">创建时间（UTC）</th>
                  <th className="table-head">操作</th>
                </tr>
              </thead>
              <tbody>
                {batches.map((batch) => {
                  const isSelected = batch.batch_id === selectedBatchId;
                  const status = BATCH_STATUS_META[batch.status];
                  const isConfirming = pendingDeleteId === batch.batch_id;
                  return (
                    <tr
                      key={batch.batch_id}
                      className={cx(
                        'border-b border-line transition-colors last:border-b-0',
                        isSelected ? 'bg-surface-raised/40 row-selected dark:bg-info/[.18]' : 'hover:bg-surface-raised/30 dark:hover:bg-white/[.06]',
                      )}
                    >
                      <td className="table-cell max-w-[260px]">
                        <div className="flex items-center gap-2">
                          <span className="truncate font-medium text-ink" title={batch.name}>
                            {batch.name}
                          </span>
                          {isSelected ? (
                            <span className="chip border-info/40 text-info">当前</span>
                          ) : null}
                        </div>
                        <p className="mono mt-0.5 truncate text-[11px] text-ink-faint" title={batch.batch_id}>
                          {batch.batch_id.slice(0, 16)}…
                        </p>
                      </td>
                      <td className="table-cell-nowrap">
                        <div className="flex items-center gap-1.5">
                          <span className="chip">{BATCH_MODE_LABELS[batch.mode]}</span>
                          <span className="mono text-[11px] text-ink-muted">{batch.platform}</span>
                        </div>
                      </td>
                      <td className="table-cell-nowrap">
                        <span className="flex items-center gap-1.5">
                          <span
                            className={cx('h-1.5 w-1.5 shrink-0 rounded-full', status.dot)}
                            aria-hidden="true"
                          />
                          <span className="text-[11px] text-ink-muted">{status.label}</span>
                        </span>
                      </td>
                      <td className="table-cell-nowrap mono text-right">
                        {formatCount(batch.total_events)}
                      </td>
                      <td className="table-cell-nowrap mono text-right">
                        {formatCount(batch.total_alerts)}
                      </td>
                      <td className="table-cell-nowrap mono text-right text-[11px] text-ink-muted">
                        {formatUtcCompact(batch.created_at)}
                      </td>
                      <td className="table-cell-nowrap">
                        {renderActions(batch, isSelected, isConfirming)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* 移动端卡片列表（避免表格横向挤压） */}
          <ul className="divide-y divide-line md:hidden">
            {batches.map((batch) => {
              const isSelected = batch.batch_id === selectedBatchId;
              const status = BATCH_STATUS_META[batch.status];
              const isConfirming = pendingDeleteId === batch.batch_id;
              return (
                <li
                  key={batch.batch_id}
                  className={cx('space-y-2 p-3', isSelected && 'bg-surface-raised/40 row-selected')}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="truncate text-[13px] font-medium text-ink">{batch.name}</p>
                      <p className="mono mt-0.5 text-[11px] text-ink-faint">
                        {formatUtcCompact(batch.created_at)} UTC
                      </p>
                    </div>
                    <span className="flex shrink-0 items-center gap-1.5 text-[11px] text-ink-muted">
                      <span className={cx('h-1.5 w-1.5 rounded-full', status.dot)} aria-hidden="true" />
                      {status.label}
                    </span>
                  </div>
                  <div className="mono flex flex-wrap items-center gap-3 text-[11px] text-ink-muted">
                    <span className="chip">{BATCH_MODE_LABELS[batch.mode]}</span>
                    <span>{batch.platform}</span>
                    <span>事件 {formatCount(batch.total_events)}</span>
                    <span>告警 {formatCount(batch.total_alerts)}</span>
                  </div>
                  <div>{renderActions(batch, isSelected, isConfirming)}</div>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </section>
  );
}
