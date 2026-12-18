import { Link } from 'react-router-dom';
import { AlertTriangle, FileCode2, FileText, Loader2, RefreshCw, RotateCcw, ShieldCheck } from 'lucide-react';
import type { BatchSummary, ReportFormat } from '../../types/api';
import type { EmptyKind } from './IncidentListPanel';

export interface InvestigationPlaceholderProps {
  kind: EmptyKind | 'idle';
  batch: BatchSummary | null;
  error: string | null;
  hasActiveFilters: boolean;
  exportingFormat: ReportFormat | null;
  onResetFilters: () => void;
  onRetry: () => void;
  onExport: (format: ReportFormat) => void;
}

export function InvestigationPlaceholder({
  kind,
  batch,
  error,
  hasActiveFilters,
  exportingFormat,
  onResetFilters,
  onRetry,
  onExport,
}: InvestigationPlaceholderProps) {
  if (kind === 'baseline') {
    return (
      <section className="panel flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
        <span className="flex h-10 w-10 items-center justify-center rounded-full border border-baseline/40 bg-baseline/10">
          <ShieldCheck className="h-5 w-5 text-baseline" aria-hidden="true" />
        </span>
        <h2 className="display-title text-[15px] font-semibold text-fg-baseline">零高危事件 · 基线洁净</h2>
        <p className="max-w-md text-[12px] leading-relaxed text-ink-muted">
          {batch
            ? `批次「${batch.name}」共解析 ${batch.total_events} 条日志，触发告警 ${batch.total_alerts} 条，未关联出任何安全威胁或隐私侵犯事件。`
            : '该批次未关联出任何安全威胁或隐私侵犯事件。'}
        </p>
        <p className="max-w-md text-[11px] leading-relaxed text-ink-faint">
          可导出批次审计报告留档，或切换到其他批次继续调查。
          {hasActiveFilters ? '当前筛选条件已生效，结果同样为空。' : ''}
        </p>
        <div className="flex flex-wrap items-center justify-center gap-2">
          <button
            type="button"
            className="btn"
            disabled={exportingFormat !== null}
            onClick={() => onExport('markdown')}
          >
            {exportingFormat === 'markdown' ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            导出批次报告 .md
          </button>
          <button
            type="button"
            className="btn"
            disabled={exportingFormat !== null}
            onClick={() => onExport('html')}
          >
            {exportingFormat === 'html' ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            导出批次报告 .html
          </button>
          <Link className="btn" to="/ingest">
            日志接入与回放
          </Link>
        </div>
      </section>
    );
  }

  if (kind === 'running') {
    return (
      <section className="panel flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
        <Loader2 className="h-5 w-5 animate-spin text-info" aria-hidden="true" />
        <h2 className="display-title text-[14px] font-medium text-ink">批次仍在回放分析中</h2>
        <p className="max-w-md text-[12px] leading-relaxed text-ink-muted">
          解析、检测与跨日志关联完成后，事件会通过 SSE 实时推送，本页列表与详情会自动刷新。
        </p>
      </section>
    );
  }

  if (kind === 'error') {
    return (
      <section className="panel flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
        <AlertTriangle className="h-5 w-5 text-security-critical" aria-hidden="true" />
        <h2 className="display-title text-[14px] font-medium text-ink">事件列表加载失败</h2>
        <p className="max-w-md break-words text-[12px] leading-relaxed text-ink-muted">{error}</p>
        <button type="button" className="btn" onClick={onRetry}>
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          重试
        </button>
      </section>
    );
  }

  if (kind === 'filtered') {
    return (
      <section className="panel flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
        <h2 className="display-title text-[14px] font-medium text-ink">当前筛选条件下没有事件</h2>
        <p className="max-w-md text-[12px] leading-relaxed text-ink-muted">
          放宽风险域、严重级别或处置状态筛选后即可继续调查。
        </p>
        <button type="button" className="btn" onClick={onResetFilters}>
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
          重置筛选
        </button>
      </section>
    );
  }

  if (kind === 'no-data') {
    return (
      <section className="panel flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
        <h2 className="display-title text-[14px] font-medium text-ink">尚未关联出任何事件</h2>
        <p className="max-w-md text-[12px] leading-relaxed text-ink-muted">
          前往日志接入与回放页启动仿真剧本或上传真实日志，跨日志关联出的事件会出现在这里。
        </p>
        <Link className="btn btn-primary" to="/ingest">
          日志接入与回放
        </Link>
      </section>
    );
  }

  return (
    <section className="panel flex flex-col items-center justify-center gap-2 px-6 py-14 text-center">
      <h2 className="display-title text-[14px] font-medium text-ink">从左侧选择一个事件开始调查</h2>
      <p className="max-w-md text-[12px] leading-relaxed text-ink-muted">
        选中后右侧会展示攻击链时间线、主体-资源关系图谱、原始日志证据与研判报告。
      </p>
    </section>
  );
}
