import { formatCount, formatUtcFull } from '../../lib/format';
import type { BatchSummary, DuplicateAction } from '../../types/api';
import { BatchDialog } from './BatchDialog';

interface DuplicateLogModalProps {
  batch: BatchSummary;
  matchedFiles: string[];
  busy: boolean;
  onCancel: () => void;
  onChoose: (action: DuplicateAction) => void;
  returnFocus?: HTMLElement | null;
}

export function DuplicateLogModal({
  batch, matchedFiles, busy, onCancel, onChoose, returnFocus,
}: DuplicateLogModalProps) {
  return (
    <BatchDialog
      title="检测到重复日志"
      busy={busy}
      onCancel={onCancel}
      returnFocus={returnFocus}
      actions={
        <>
          <button type="button" className="btn" disabled={busy} onClick={() => onChoose('new')}>
            否，新开批次
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => onChoose('append')}>
            是，接到旧批次
          </button>
        </>
      }
    >
      <p>该日志已经上传过了，是否需要接在旧的日志批次上？</p>
      <div className="space-y-1 rounded-lg border border-line bg-canvas/60 px-3 py-2 text-[12px] text-ink-muted">
        <div className="flex items-center justify-between gap-2">
          <span className="font-medium text-ink">{batch.name}</span>
          <span className="chip mono shrink-0" title={batch.batch_id}>{batch.batch_id.slice(0, 12)}</span>
        </div>
        <div className="mono flex flex-wrap justify-between gap-x-2 text-[11px]">
          <span>事件 {formatCount(batch.total_events)} · 告警 {formatCount(batch.total_alerts)}</span>
          <time dateTime={batch.created_at}>{formatUtcFull(batch.created_at)} UTC</time>
        </div>
        {matchedFiles.length > 0 && <p>匹配文件：{matchedFiles.join('、')}</p>}
      </div>
      <p className="text-[11px] text-ink-muted">如果选择「否」，将新开一个批次记录。</p>
    </BatchDialog>
  );
}
