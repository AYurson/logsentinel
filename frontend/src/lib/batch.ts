import type { BatchSummary } from '../types/api';

export const BATCH_MODE_LABELS: Record<BatchSummary['mode'], string> = {
  upload: '上传',
  replay: '回放',
  push: '推送',
};

export const BATCH_STATUS_META: Record<BatchSummary['status'], { label: string; dot: string }> = {
  pending: { label: '排队中', dot: 'bg-ink-faint' },
  running: { label: '运行中', dot: 'bg-info' },
  completed: { label: '已完成', dot: 'bg-baseline' },
  failed: { label: '失败', dot: 'bg-security-critical' },
  stopped: { label: '已停止', dot: 'bg-ink-muted' },
};
