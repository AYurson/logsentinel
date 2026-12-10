import { Fragment, useMemo } from 'react';
import type { RefObject } from 'react';
import { Crosshair, X } from 'lucide-react';
import { SourceTypeBadge } from '../../components/soc/Badges';
import { Segmented } from '../../components/ui/Segmented';
import { HIGHLIGHT_LEGEND, HIGHLIGHT_STYLES, splitHighlights } from '../../lib/evidence';
import { cx, formatUtcFull } from '../../lib/format';
import type { EvidenceLine } from '../../types/api';

export interface ActiveFocus {
  kind: 'step' | 'node';
  id: string;
  label: string;
  sub: string;
  eventIds: string[];
}

function EvidenceRow({ line, shortId }: { line: EvidenceLine; shortId: string }) {
  const highlightKey = line.highlights.join('\u0000');
  const segments = useMemo(
    () => splitHighlights(line.raw_log, line.highlights),
    [line.raw_log, highlightKey], // eslint-disable-line react-hooks/exhaustive-deps
  );

  return (
    <li className="relative flex gap-3 px-4 py-2.5 transition-colors hover:bg-surface-raised/30">
      <span
        className="mono w-11 shrink-0 pt-0.5 text-right text-[11px] text-ink-faint"
        title={`原始文件行号：${line.line_number}`}
      >
        #{line.line_number}
      </span>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <SourceTypeBadge sourceType={line.source_type} />
          <time
            className="mono text-[11px] text-ink-muted"
            dateTime={line.timestamp}
            title="事件时间（UTC）"
          >
            {formatUtcFull(line.timestamp)} <span className="text-ink-faint">UTC</span>
          </time>
          <span className="mono text-[11px] text-ink-faint" title={`事件 ID：${line.event_id}`}>
            {shortId}
          </span>
          {line.alert_id ? (
            <span className="mono text-[11px] text-ink-faint" title={`所属告警：${line.alert_id}`}>
              告警 {line.alert_id.slice(0, 10)}…
            </span>
          ) : null}
        </div>
        <p className="mono mt-1.5 whitespace-pre-wrap [overflow-wrap:anywhere] text-[11px] leading-[1.7] text-ink/90">
          {segments.map((segment, index) =>
            segment.kind ? (
              <mark
                key={index}
                className={cx('rounded-[2px] px-[1px]', HIGHLIGHT_STYLES[segment.kind].mark)}
                title={HIGHLIGHT_STYLES[segment.kind].label}
              >
                {segment.text}
              </mark>
            ) : (
              <Fragment key={index}>{segment.text}</Fragment>
            ),
          )}
        </p>
      </div>
    </li>
  );
}

export interface EvidencePanelProps {
  panelRef: RefObject<HTMLDivElement>;
  total: number;
  lines: EvidenceLine[];
  focus: ActiveFocus | null;
  sort: 'time' | 'line';
  onSortChange: (sort: 'time' | 'line') => void;
  onClearFocus: () => void;
}

export function EvidencePanel({
  panelRef,
  total,
  lines,
  focus,
  sort,
  onSortChange,
  onClearFocus,
}: EvidencePanelProps) {
  return (
    <section ref={panelRef} className="panel" aria-label="原始日志证据">
      <div className="panel-head">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="panel-title">原始日志证据</h3>
            <span className="chip">
              {focus ? `已筛选 ${lines.length} / ${total} 行` : `共 ${total} 行`}
            </span>
          </div>
          <p className="panel-note">等宽保留原始行，语义高亮命中的 IP / 路径 / 命令 / 主体</p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Segmented
            ariaLabel="证据排序"
            size="sm"
            value={sort}
            options={[
              { value: 'time', label: '时间序' },
              { value: 'line', label: '行号序' },
            ]}
            onChange={onSortChange}
          />
          {focus ? (
            <button type="button" className="btn h-7 px-2 text-[11px]" onClick={onClearFocus}>
              <X className="h-3 w-3" aria-hidden="true" />
              显示全部证据
            </button>
          ) : null}
        </div>
      </div>

      {focus ? (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-info/25 bg-info/5 px-4 py-2 text-[12px]">
          <span className="flex min-w-0 items-center gap-2">
            <Crosshair className="h-3.5 w-3.5 flex-none text-info" aria-hidden="true" />
            <span className="text-ink-muted">
              {focus.kind === 'step' ? '时间线步骤聚焦' : '图谱节点聚焦'}：
            </span>
            <span className="mono truncate font-medium text-ink" title={focus.label}>
              {focus.label}
            </span>
            <span className="text-[11px] text-ink-faint">（{focus.sub}）</span>
          </span>
          <button
            type="button"
            className="text-[11px] text-info hover:underline"
            onClick={onClearFocus}
          >
            取消聚焦
          </button>
        </div>
      ) : null}

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-line px-4 py-2 text-[11px] text-ink-faint">
        <span>高亮图例</span>
        {HIGHLIGHT_LEGEND.map((kind) => (
          <span key={kind} className="inline-flex items-center gap-1.5 text-ink-muted">
            <span className={cx('h-1.5 w-1.5 rounded-full', HIGHLIGHT_STYLES[kind].dot)} aria-hidden="true" />
            {HIGHLIGHT_STYLES[kind].label}
          </span>
        ))}
      </div>

      {lines.length === 0 ? (
        <div className="px-4 py-10 text-center">
          <p className="text-[13px] text-ink-muted">
            {focus ? '该步骤 / 节点暂无匹配的原始日志行' : '该事件暂未收集到原始日志证据'}
          </p>
          {focus ? (
            <button type="button" className="btn mt-3" onClick={onClearFocus}>
              恢复全部证据行
            </button>
          ) : null}
        </div>
      ) : (
        <ul className="max-h-[460px] divide-y divide-line overflow-y-auto">
          {lines.map((line) => (
            <EvidenceRow
              key={line.event_id}
              line={line}
              shortId={`${line.event_id.slice(0, 12)}…`}
            />
          ))}
        </ul>
      )}
    </section>
  );
}
