import { useState } from 'react';
import { useSoc } from '../../context/SocContext';
import { describeError } from '../../lib/format';
import { BatchDialog } from './BatchDialog';

export function ClearBatchesModal() {
  const { clearBatchesModalOpen, closeClearBatchesModal, clearAllBatchesAndReset, batches } = useSoc();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!clearBatchesModalOpen) return null;

  const close = () => {
    setError(null);
    closeClearBatchesModal();
  };

  const confirmClear = async () => {
    if (busy || !batches.length) return;
    setBusy(true);
    setError(null);
    try {
      await clearAllBatchesAndReset();
      close();
    } catch (cause) {
      setError(describeError(cause, '清空批次失败'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <BatchDialog
      title="清空全部批次"
      busy={busy}
      onCancel={close}
      actions={
        <button
          type="button"
          className="btn !border-transparent !bg-fg-critical !text-white dark:!bg-security-critical dark:!text-canvas"
          disabled={busy || !batches.length}
          onClick={confirmClear}
        >
          {busy ? '清空中…' : '确认清空'}
        </button>
      }
    >
      <p>将清空全部 {batches.length} 个批次及其关联的日志事件、告警和事件链。此操作不可恢复。</p>
      <p className="text-[12px] text-ink-muted">所有回放将停止，检测规则与模型配置会保留。</p>
      {error && <p role="alert" className="text-fg-critical">{error}</p>}
    </BatchDialog>
  );
}
