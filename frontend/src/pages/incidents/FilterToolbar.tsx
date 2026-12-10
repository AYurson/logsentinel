import { FileCode2, FileText, Loader2, RotateCcw } from 'lucide-react';
import { INCIDENT_STATUS_LABELS, SEVERITY_LABELS } from '../../components/soc/Badges';
import { Segmented, type SegmentedOption } from '../../components/ui/Segmented';
import type { IncidentStatus, ReportFormat, RiskDomain, Severity } from '../../types/api';

export type FilterValue<T extends string> = 'all' | T;

const DOMAIN_FILTERS: readonly SegmentedOption<FilterValue<RiskDomain>>[] = [
  { value: 'all', label: '全部' },
  { value: 'security', label: '安全威胁', dot: 'bg-security-critical' },
  { value: 'privacy', label: '隐私侵犯', dot: 'bg-privacy-sensitive' },
];

const SEVERITY_FILTERS: readonly SegmentedOption<FilterValue<Severity>>[] = [
  { value: 'all', label: '全部' },
  { value: 'critical', label: SEVERITY_LABELS.critical },
  { value: 'high', label: SEVERITY_LABELS.high },
  { value: 'medium', label: SEVERITY_LABELS.medium },
  { value: 'low', label: SEVERITY_LABELS.low },
];

const STATUS_FILTERS: readonly SegmentedOption<FilterValue<IncidentStatus>>[] = [
  { value: 'all', label: '全部' },
  { value: 'open', label: INCIDENT_STATUS_LABELS.open },
  { value: 'investigating', label: INCIDENT_STATUS_LABELS.investigating },
  { value: 'confirmed', label: INCIDENT_STATUS_LABELS.confirmed },
  { value: 'false_positive', label: INCIDENT_STATUS_LABELS.false_positive },
  { value: 'resolved', label: INCIDENT_STATUS_LABELS.resolved },
];

export interface FilterToolbarProps {
  riskDomain: FilterValue<RiskDomain>;
  severity: FilterValue<Severity>;
  status: FilterValue<IncidentStatus>;
  onRiskDomainChange: (value: FilterValue<RiskDomain>) => void;
  onSeverityChange: (value: FilterValue<Severity>) => void;
  onStatusChange: (value: FilterValue<IncidentStatus>) => void;
  hasActiveFilters: boolean;
  onResetFilters: () => void;
  exportScope: string;
  exportingFormat: ReportFormat | null;
  exportNotice: { tone: 'ok' | 'error'; text: string } | null;
  onExport: (format: ReportFormat) => void;
}

export function FilterToolbar({
  riskDomain,
  severity,
  status,
  onRiskDomainChange,
  onSeverityChange,
  onStatusChange,
  hasActiveFilters,
  onResetFilters,
  exportScope,
  exportingFormat,
  exportNotice,
  onExport,
}: FilterToolbarProps) {
  return (
    <section className="panel" aria-label="事件筛选与报告导出">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-3 py-2.5">
        <Segmented
          label="风险域"
          compactLabelOnMobile
          options={DOMAIN_FILTERS}
          value={riskDomain}
          onChange={onRiskDomainChange}
        />
        <Segmented
          label="严重级别"
          compactLabelOnMobile
          options={SEVERITY_FILTERS}
          value={severity}
          onChange={onSeverityChange}
        />
        <Segmented
          label="处置状态"
          compactLabelOnMobile
          options={STATUS_FILTERS}
          value={status}
          onChange={onStatusChange}
        />
        {hasActiveFilters ? (
          <button type="button" className="btn h-7 px-2 text-[11px]" onClick={onResetFilters}>
            <RotateCcw className="h-3 w-3" aria-hidden="true" />
            重置筛选
          </button>
        ) : null}

        <div className="ml-auto flex flex-wrap items-center justify-end gap-2">
          <span className="chip max-w-[200px] truncate" title={`导出范围：${exportScope}`}>
            报告 · {exportScope}
          </span>
          <button
            type="button"
            className="btn"
            disabled={exportingFormat !== null}
            onClick={() => onExport('markdown')}
            title={`导出「${exportScope}」的 Markdown 审计报告`}
          >
            {exportingFormat === 'markdown' ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            {exportingFormat === 'markdown' ? '导出中…' : 'Markdown'}
          </button>
          <button
            type="button"
            className="btn"
            disabled={exportingFormat !== null}
            onClick={() => onExport('html')}
            title={`导出「${exportScope}」的 HTML 审计报告`}
          >
            {exportingFormat === 'html' ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            {exportingFormat === 'html' ? '导出中…' : 'HTML'}
          </button>
        </div>
      </div>

      {exportNotice ? (
        <p
          role={exportNotice.tone === 'error' ? 'alert' : 'status'}
          aria-live="polite"
          className={`border-t border-line px-3 py-1.5 text-[11px] ${
            exportNotice.tone === 'error' ? 'text-fg-critical' : 'text-fg-baseline'
          }`}
        >
          {exportNotice.text}
        </p>
      ) : null}
    </section>
  );
}
