import { useCallback, useEffect, useRef, useState } from 'react';
import type { ChangeEvent, DragEvent, KeyboardEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { ArrowRight, FileUp, X } from 'lucide-react';
import {
  checkUploadDuplicate,
  listScenarios,
  pauseReplay,
  resumeReplay,
  stopReplay,
  uploadLogs,
} from '../api/client';
import { SourceTypeBadge } from '../components/soc/Badges';
import { DuplicateLogModal } from '../components/ui/DuplicateLogModal';
import { useSoc } from '../context/SocContext';
import { cx, describeError, formatBytes, formatCount } from '../lib/format';
import type {
  DuplicateAction,
  DuplicateCheckResult,
  IngestUploadResult,
  Platform,
  ReplaySpeed,
  ScenarioManifest,
} from '../types/api';
import { DEFAULT_SPEED, ScenarioCard, type ControlAction } from './ingest/ScenarioCard';

const SOURCE_MODES: readonly { value: string; label: string }[] = [
  { value: 'auto', label: '自动识别' },
  { value: 'auth', label: 'auth · 认证日志' },
  { value: 'syslog', label: 'syslog · 系统日志' },
  { value: 'auditd', label: 'auditd · 审计日志' },
  { value: 'logcat', label: 'logcat · Android 日志' },
];

function inferPlatform(sourceMode: string, files: File[]): Platform {
  if (sourceMode === 'logcat') return 'android';
  if (
    sourceMode === 'auto' &&
    files.length > 0 &&
    files.every((file) => /logcat|android|healthapp/i.test(file.name))
  ) {
    return 'android';
  }
  return 'linux';
}

/** 合并并去重新选中的文件（调用方必须先同步快照 FileList，避免清空 input 后列表被浏览器同步清空）。 */
export function mergeSelectedFiles(current: readonly File[], incoming: readonly File[]): File[] {
  if (incoming.length === 0) return [...current];
  const seen = new Set(current.map((file) => `${file.name}:${file.size}`));
  const additions = incoming.filter((file) => !seen.has(`${file.name}:${file.size}`));
  return additions.length === 0 ? [...current] : [...current, ...additions];
}

export function IngestPage() {
  const navigate = useNavigate();
  const {
    setSelectedBatchId,
    batches,
    refreshBatches,
    activeReplay,
    setActiveReplay,
    replayProgress,
    bumpDataVersion,
    startScenarioReplay,
  } = useSoc();

  const [scenarios, setScenarios] = useState<ScenarioManifest[]>([]);
  const [scenariosLoading, setScenariosLoading] = useState(true);
  const [scenariosError, setScenariosError] = useState<string | null>(null);
  const [scenarioToken, setScenarioToken] = useState(0);
  const [speeds, setSpeeds] = useState<Record<string, ReplaySpeed>>({});
  const [startingId, setStartingId] = useState<string | null>(null);
  const [replayError, setReplayError] = useState<string | null>(null);
  const [controlPending, setControlPending] = useState<ControlAction | null>(null);

  useEffect(() => {
    let cancelled = false;
    setScenariosLoading(true);
    listScenarios()
      .then((list) => {
        if (cancelled) return;
        setScenarios(list);
        setScenariosError(null);
      })
      .catch((cause) => {
        if (!cancelled) setScenariosError(describeError(cause, '加载仿真剧本清单失败'));
      })
      .finally(() => {
        if (!cancelled) setScenariosLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [scenarioToken]);

  const sessionLive =
    activeReplay != null && (activeReplay.status === 'running' || activeReplay.status === 'paused');

  const handleStart = useCallback(
    async (scenario: ScenarioManifest) => {
      const speed = speeds[scenario.scenario_id] ?? DEFAULT_SPEED;
      setStartingId(scenario.scenario_id);
      setReplayError(null);
      try {
        const session = await startScenarioReplay(scenario.scenario_id, speed);
        setSelectedBatchId(session.batch_id);
      } catch (cause) {
        setReplayError(describeError(cause, '启动剧本回放失败'));
      } finally {
        setStartingId(null);
      }
    },
    [setSelectedBatchId, speeds, startScenarioReplay],
  );

  const handleControl = useCallback(
    async (action: ControlAction) => {
      if (!activeReplay) return;
      setControlPending(action);
      setReplayError(null);
      try {
        const next =
          action === 'pause'
            ? await pauseReplay(activeReplay.session_id)
            : action === 'resume'
              ? await resumeReplay(activeReplay.session_id)
              : await stopReplay(activeReplay.session_id);
        setActiveReplay(next);
        if (next.status === 'stopped' || next.status === 'completed') {
          void refreshBatches();
          bumpDataVersion();
        }
      } catch (cause) {
        setReplayError(describeError(cause, '回放控制失败'));
      } finally {
        setControlPending(null);
      }
    },
    [activeReplay, bumpDataVersion, refreshBatches, setActiveReplay],
  );

  const fileInputRef = useRef<HTMLInputElement>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [dragging, setDragging] = useState(false);
  const [sourceMode, setSourceMode] = useState<string>('auto');
  const [batchName, setBatchName] = useState('');
  const submitRef = useRef<HTMLButtonElement>(null);
  const [duplicate, setDuplicate] = useState<DuplicateCheckResult | null>(null);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadResult, setUploadResult] = useState<IngestUploadResult | null>(null);

  const mergeFiles = (incoming: FileList | readonly File[] | null) => {
    if (uploading || !incoming || incoming.length === 0) return;
    // 关键修复：event.target.files 是实时 FileList，必须在清空 input.value 之前同步拷贝为静态数组，
    // 否则 React 18 批处理延迟执行 setFiles 回调时，FileList 已被浏览器清空为 []。
    const snapshot = Array.from(incoming);
    setUploadError(null);
    setUploadResult(null);
    setFiles((current) => mergeSelectedFiles(current, snapshot));
  };

  const handleFileInput = (event: ChangeEvent<HTMLInputElement>) => {
    const picked = event.target.files ? Array.from(event.target.files) : [];
    mergeFiles(picked);
    event.target.value = '';
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    const dropped = event.dataTransfer.files ? Array.from(event.dataTransfer.files) : [];
    mergeFiles(dropped);
  };

  const openFileDialog = () => fileInputRef.current?.click();

  const handleDropZoneKey = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      openFileDialog();
    }
  };

  const clearFiles = () => {
    setFiles([]);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const handleUpload = async (action?: DuplicateAction) => {
    if (uploading) return;
    if (files.length === 0) return;
    setUploading(true);
    setUploadError(null);
    try {
      if (!action) {
        const check = await checkUploadDuplicate(files, sourceMode);
        if (check.duplicate && check.existing_batch) {
          setDuplicate(check);
          return;
        }
      }
      const result = await uploadLogs(files, {
        duplicateAction: action ?? 'new',
        targetBatchId: action === 'append' ? duplicate?.existing_batch?.batch_id : undefined,
        sourceType: sourceMode,
        batchName: batchName.trim() || undefined,
        platform: inferPlatform(sourceMode, files),
      });
      setUploadResult(result);
      clearFiles();
      void refreshBatches();
      bumpDataVersion();
    } catch (cause) {
      setUploadError(describeError(cause, '日志上传失败'));
    } finally {
      if (action) setDuplicate(null);
      setUploading(false);
    }
  };

  const observeOnDashboard = (batchId: string) => {
    setSelectedBatchId(batchId);
    navigate('/');
  };

  const viewLogs = (batchId: string) => {
    setSelectedBatchId(batchId);
    navigate('/logs');
  };

  const sessionProgress =
    activeReplay && replayProgress?.session_id === activeReplay.session_id
      ? replayProgress
      : null;
  const sessionBatch =
    activeReplay != null
      ? (batches.find((batch) => batch.batch_id === activeReplay.batch_id) ?? null)
      : null;

  return (
    <div className="grid gap-5 xl:grid-cols-12">
      <section className="panel min-w-0 xl:col-span-7">
        <div className="panel-head">
          <h2 className="panel-title">内置仿真剧本回放</h2>
          <span className="mono shrink-0 text-[11px] text-ink-faint">
            {scenariosLoading ? '加载中…' : `${scenarios.length} 套剧本`}
          </span>
        </div>

        {scenariosError ? (
          <div className="flex flex-wrap items-center gap-2 px-4 py-3 text-[11px] text-fg-critical">
            <span>剧本清单加载失败：{scenariosError}</span>
            <button
              type="button"
              className="btn"
              onClick={() => setScenarioToken((token) => token + 1)}
            >
              重试
            </button>
          </div>
        ) : null}

        {replayError ? (
          <p role="alert" className="border-b border-line px-4 py-2 text-[11px] text-fg-critical">
            {replayError}
          </p>
        ) : null}

        {scenariosLoading ? (
          <div className="flex items-center justify-center gap-2.5 px-4 py-12">
            <span
              className="h-4 w-4 animate-spin rounded-full border-2 dark:border border-line border-t-info"
              aria-hidden="true"
            />
            <span className="mono text-[11px] text-ink-faint">正在读取剧本清单…</span>
          </div>
        ) : scenarios.length === 0 ? (
          <div className="px-4 py-12 text-center">
            <p className="text-[12px] text-ink-muted">后端未返回任何剧本</p>
          </div>
        ) : (
          <div className="divide-y divide-line">
            {scenarios.map((scenario) => {
              const session =
                activeReplay?.scenario_id === scenario.scenario_id ? activeReplay : null;
              return (
                <ScenarioCard
                  key={scenario.scenario_id}
                  scenario={scenario}
                  speed={speeds[scenario.scenario_id] ?? DEFAULT_SPEED}
                  onSpeedChange={(next) =>
                    setSpeeds((current) => ({ ...current, [scenario.scenario_id]: next }))
                  }
                  onStart={() => void handleStart(scenario)}
                  starting={startingId === scenario.scenario_id}
                  startDisabled={sessionLive && session == null}
                  session={session}
                  progress={session ? sessionProgress : null}
                  sessionBatch={session ? sessionBatch : null}
                  controlPending={controlPending}
                  onControl={(action) => void handleControl(action)}
                />
              );
            })}
          </div>
        )}
      </section>

      <section className="panel min-w-0 self-start xl:col-span-5">
        <div className="panel-head">
          <h2 className="panel-title">离线日志上传</h2>
        </div>

        <div className="space-y-4 p-5">
          <input
            ref={fileInputRef}
            disabled={uploading}
            type="file"
            multiple
            className="hidden"
            onChange={handleFileInput}
          />
          <div
            role="button"
            aria-disabled={uploading}
            tabIndex={uploading ? -1 : 0}
            onClick={openFileDialog}
            onKeyDown={handleDropZoneKey}
            onDragOver={(event) => {
              event.preventDefault();
              if (!dragging) setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={handleDrop}
            className={cx(
              'flex cursor-pointer flex-col items-center justify-center gap-2 rounded-md border border-dashed px-4 py-10 text-center transition-colors',
              dragging
                ? 'border-info bg-info/5 dark:bg-info/[.08]'
                : 'border-line-strong bg-canvas/60 hover:border-ink-faint',
            )}
          >
            <FileUp className="h-5 w-5 text-ink-faint" aria-hidden="true" />
            <p className="text-[13px] text-ink-muted">
              拖拽日志文件到此处，或 <span className="text-info">点击选择</span>
            </p>
            <p className="mono text-[11px] text-ink-faint">.log / .txt · 支持多文件</p>
          </div>

          {files.length > 0 ? (
            <ul className="divide-y divide-line rounded-md border border-line bg-canvas">
              {files.map((file) => (
                <li
                  key={`${file.name}:${file.size}`}
                  className="flex items-center gap-2 px-3 py-2 text-[11px]"
                >
                  <span className="mono truncate text-ink" title={file.name}>
                    {file.name}
                  </span>
                  <span className="mono ml-auto shrink-0 text-ink-faint">
                    {formatBytes(file.size)}
                  </span>
                  <button
                    type="button"
                    className="shrink-0 rounded p-0.5 text-ink-faint transition-colors hover:text-ink"
                    disabled={uploading}
                    aria-label={`移除 ${file.name}`}
                    onClick={() =>
                      setFiles((current) => current.filter((item) => item !== file))
                    }
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </li>
              ))}
            </ul>
          ) : null}

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block space-y-1.5">
              <span className="block text-[11px] text-ink-faint">来源识别</span>
              <select
                disabled={uploading}
                className="field"
                value={sourceMode}
                onChange={(event) => setSourceMode(event.target.value)}
              >
                {SOURCE_MODES.map((mode) => (
                  <option key={mode.value} value={mode.value}>
                    {mode.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="block space-y-1.5">
              <span className="block text-[11px] text-ink-faint">批次名称（可选）</span>
              <input
                type="text"
                disabled={uploading}
                className="field"
                value={batchName}
                onChange={(event) => setBatchName(event.target.value)}
                placeholder="自动命名"
                maxLength={80}
              />
            </label>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              className="btn btn-primary"
              ref={submitRef}
              onClick={() => void handleUpload()}
              disabled={files.length === 0 || uploading}
            >
              {uploading ? '上传并分析中…' : '上传并分析'}
            </button>
            {files.length > 0 && !uploading ? (
              <button type="button" className="btn" onClick={clearFiles}>
                清空已选（{files.length}）
              </button>
            ) : null}
          </div>

          {uploadError ? (
            <p
              role="alert"
              className="rounded-md border border-security-critical/40 bg-security-critical/10 px-3 py-2 text-[12px] text-fg-critical"
            >
              {uploadError}
            </p>
          ) : null}

          {uploadResult ? (
            <div className="rounded-md border border-line bg-canvas p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                <span className="font-medium text-ink">
                  {uploadResult.appended
                    ? '已追加至旧批次'
                    : uploadResult.total_events > 0 ? '导入与分析完成' : '文件已上传，但未解析出日志事件'}
                </span>
                <span className="mono text-[11px] text-ink-faint">
                  事件 {formatCount(uploadResult.total_events)} · 告警{' '}
                  {formatCount(uploadResult.total_alerts)} · 事件链{' '}
                  {formatCount(uploadResult.total_incidents)}
                </span>
              </div>
              <ul className="mt-2.5 divide-y divide-line border-t border-line pt-2">
                {uploadResult.files.map((file) => (
                  <li
                    key={file.filename}
                    className="flex flex-wrap items-center gap-2 py-1.5 text-[11px]"
                  >
                    <span className="mono truncate text-ink">{file.filename}</span>
                    <SourceTypeBadge sourceType={file.source_type} />
                    <span className="mono ml-auto text-ink-muted">
                      {formatCount(file.parsed)} / {formatCount(file.lines)} 行
                    </span>
                  </li>
                ))}
              </ul>
              <div className="mt-3 flex flex-wrap gap-2">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => observeOnDashboard(uploadResult.batch_id)}
                >
                  查看大屏
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={() => viewLogs(uploadResult.batch_id)}
                >
                  查看原始日志
                </button>
              </div>
            </div>
          ) : null}
        </div>
      </section>
      {duplicate?.existing_batch && (
        <DuplicateLogModal
          batch={duplicate.existing_batch}
          matchedFiles={duplicate.matched_files}
          busy={uploading}
          onCancel={() => setDuplicate(null)}
          onChoose={handleUpload}
          returnFocus={submitRef.current}
        />
      )}
    </div>
  );
}
