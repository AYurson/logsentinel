import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { deleteBatch } from '../api/client';
import { useSoc } from '../context/SocContext';
import { describeError } from '../lib/format';
import { BatchTable } from './ingest/BatchTable';

export function BatchesPage() {
  const navigate = useNavigate();
  const {
    selectedBatchId,
    setSelectedBatchId,
    batches,
    batchesLoading,
    refreshBatches,
    openClearBatchesModal,
    bumpDataVersion,
  } = useSoc();

  const [pendingDeleteId, setPendingDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [batchError, setBatchError] = useState<string | null>(null);

  const handleDelete = async (batchId: string) => {
    setDeletingId(batchId);
    setBatchError(null);
    try {
      await deleteBatch(batchId);
      setPendingDeleteId(null);
      await refreshBatches();
      bumpDataVersion();
    } catch (cause) {
      setBatchError(describeError(cause, '删除批次失败'));
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="space-y-5">
      <BatchTable
        batches={batches}
        batchesLoading={batchesLoading}
        selectedBatchId={selectedBatchId}
        pendingDeleteId={pendingDeleteId}
        deletingId={deletingId}
        batchError={batchError}
        onSelectBatch={(batchId) => {
          setSelectedBatchId(batchId);
          if (batchId) navigate('/');
        }}
        onClear={openClearBatchesModal}
        onRefresh={() => void refreshBatches()}
        onViewLogs={(batchId) => {
          setSelectedBatchId(batchId);
          navigate('/logs');
        }}
        onRequestDelete={setPendingDeleteId}
        onConfirmDelete={(id) => void handleDelete(id)}
      />
    </div>
  );
}
