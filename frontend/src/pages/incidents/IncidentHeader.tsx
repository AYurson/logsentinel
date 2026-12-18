import { Fragment, useMemo } from 'react';
import type { ReactNode } from 'react';
import { ArrowRight, Clock, FileCode2, FileText, Loader2, Server } from 'lucide-react';
import {
  INCIDENT_STATUS_LABELS,
  IncidentStatusBadge,
  RiskDomainBadge,
  SeverityBadge,
  StageBadge,
} from '../../components/soc/Badges';
import { Segmented } from '../../components/ui/Segmented';
import { cx, formatDuration, formatUtcFull } from '../../lib/format';
import { INCIDENT_STATUS_ORDER } from '../../types/api';
import type { IncidentDetail, IncidentStatus, ReportFormat } from '../../types/api';

function MetaCell({
  icon,
  label,
  value,
  sub,
  mono = false,
}: {
  icon?: ReactNode;
  label: string;
  value: string;
  sub?: string;
  mono?: boolean;
}) {
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-1.5 text-[11px] text-ink-faint">
        {icon}
        <span>{label}</span>
      </div>
      <div
        className={cx('mt-0.5 text-[12px] text-ink', mono && 'mono whitespace-nowrap')}
        title={value}
      >
        {value}
      </div>
      {sub ? <div className="mono mt-0.5 truncate text-[11px] text-ink-faint">{sub}</div> : null}
    </div>
  );
}

export interface IncidentHeaderProps {
  detail: IncidentDetail;
  statusSaving: IncidentStatus | null;
  statusNote: { tone: 'ok' | 'error'; text: string } | null;
  exportingFormat: ReportFormat | null;
  onChangeStatus: (status: IncidentStatus) => void;
  onExport: (format: ReportFormat) => void;
  syncing: boolean;
}

export function IncidentHeader({
  detail,
  statusSaving,
  statusNote,
  exportingFormat,
  onChangeStatus,
  onExport,
  syncing,
}: IncidentHeaderProps) {
  const stages = useMemo(() => Array.from(new Set(detail.stages)), [detail.stages]);

  return (
    <section className="panel" aria-label="事件概览">
      <div className="flex flex-col gap-3 border-b border-line px-4 py-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <SeverityBadge severity={detail.severity} />
            <RiskDomainBadge riskDomain={detail.risk_domain} />
            <IncidentStatusBadge status={detail.status} />
            {syncing ? (
              <span className="chip" title="正在与后端同步最新数据">
                <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                同步中
              </span>
            ) : null}
          </div>
          <h2 className="display-title mt-2 text-[16px] font-semibold leading-snug tracking-tight text-ink">
            {detail.title}
          </h2>
          {detail.summary ? (
            <p className="mt-1 text-[12px] leading-relaxed text-ink-muted">{detail.summary}</p>
          ) : null}
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          <button
            type="button"
            className="btn"
            disabled={exportingFormat !== null}
            onClick={() => onExport('markdown')}
            title="导出该事件的 Markdown 审计报告"
          >
            {exportingFormat === 'markdown' ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            {exportingFormat === 'markdown' ? '导出中…' : '导出 MD'}
          </button>
          <button
            type="button"
            className="btn"
            disabled={exportingFormat !== null}
            onClick={() => onExport('html')}
            title="导出该事件的 HTML 审计报告"
          >
            {exportingFormat === 'html' ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            {exportingFormat === 'html' ? '导出中…' : '导出 HTML'}
          </button>
        </div>
      </div>

      {/* 完整显示 UTC 时间戳（精确到秒），不截断关键调查时间线 */}
      <div className="grid grid-cols-1 gap-x-6 gap-y-3 px-4 py-3 sm:grid-cols-2 xl:grid-cols-4">
        <MetaCell
          icon={<Server className="h-3 w-3" aria-hidden="true" />}
          label="受影响主机"
          value={detail.host || '—'}
          sub={`${detail.incident_id.slice(0, 10)} · ${detail.batch_id.slice(0, 10)}`}
          mono
        />
        <MetaCell
          icon={<Clock className="h-3 w-3" aria-hidden="true" />}
          label="首次出现（UTC）"
          value={formatUtcFull(detail.first_seen)}
          mono
        />
        <MetaCell
          icon={<Clock className="h-3 w-3" aria-hidden="true" />}
          label="最近活动（UTC）"
          value={formatUtcFull(detail.last_seen)}
          mono
        />
        <MetaCell
          label="跨度与规模"
          value={`${formatDuration(detail.first_seen, detail.last_seen)} · ${detail.alert_count} 告警`}
          sub={`规则 ${detail.rule_ids.length} 条 · 证据 ${detail.evidence.length} 行`}
        />
      </div>

      <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5 border-t border-line px-4 py-2.5">
        <span className="text-[11px] font-medium text-ink-faint">攻击链</span>
        {stages.length === 0 ? (
          <span className="text-[12px] text-ink-faint">未标注攻击阶段</span>
        ) : (
          stages.map((stage, index) => (
            <Fragment key={`${stage}-${index}`}>
              {index > 0 ? (
                <ArrowRight className="h-3 w-3 flex-none text-ink-faint" aria-hidden="true" />
              ) : null}
              <StageBadge stage={stage} />
            </Fragment>
          ))
        )}
        {detail.rule_ids.length > 0 ? (
          <div className="flex flex-wrap items-center gap-1 sm:ml-auto">
            {detail.rule_ids.map((ruleId) => (
              <span key={ruleId} className="chip" title={`命中规则：${ruleId}`}>
                {ruleId}
              </span>
            ))}
          </div>
        ) : null}
      </div>

      <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-t border-line px-4 py-2.5">
        <Segmented
          label="处置状态"
          ariaLabel="处置状态流转"
          value={detail.status}
          disabledValue={statusSaving !== null}
          loadingValue={statusSaving}
          options={INCIDENT_STATUS_ORDER.map((status) => ({
            value: status,
            label: INCIDENT_STATUS_LABELS[status],
            title:
              status === detail.status
                ? `当前状态：${INCIDENT_STATUS_LABELS[status]}`
                : `流转为「${INCIDENT_STATUS_LABELS[status]}」（立即持久化）`,
          }))}
          onChange={onChangeStatus}
        />
        {statusNote ? (
          <span
            role="status"
            aria-live="polite"
            className={cx(
              'text-[11px]',
              statusNote.tone === 'ok' ? 'text-fg-baseline' : 'text-fg-critical',
            )}
          >
            {statusNote.text}
          </span>
        ) : null}
      </div>
    </section>
  );
}
