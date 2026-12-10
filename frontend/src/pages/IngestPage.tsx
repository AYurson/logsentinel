import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ChangeEvent, DragEvent, KeyboardEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { ArrowRight, FileUp, Smartphone, X } from 'lucide-react';
import {
  deleteBatch,
  listAlerts,
  listScenarios,
  pauseReplay,
  pushLogs,
  resumeReplay,
  stopReplay,
  uploadLogs,
} from '../api/client';
import { RiskDomainBadge, SeverityBadge, SourceTypeBadge } from '../components/soc/Badges';
import { CopyButton } from '../components/ui/CopyButton';
import { useSoc } from '../context/SocContext';
import {
  cx,
  describeError,
  formatBytes,
  formatCount,
  formatUtcCompact,
} from '../lib/format';
import type {
  Alert,
  IngestUploadResult,
  Platform,
  ReplaySpeed,
  ScenarioManifest,
} from '../types/api';
import { BatchTable } from './ingest/BatchTable';
import { DEFAULT_SPEED, ScenarioCard, type ControlAction } from './ingest/ScenarioCard';

const SOURCE_MODES: readonly { value: string; label: string }[] = [
  { value: 'auto', label: 'auto · 自动识别' },
  { value: 'auth', label: 'auth · 认证日志' },
  { value: 'syslog', label: 'syslog · 系统日志' },
  { value: 'auditd', label: 'auditd · 审计日志' },
  { value: 'logcat', label: 'logcat · Android 日志' },
];

const PUSH_ENDPOINT = 'http://127.0.0.1:8000/api/v1/ingest/push';
const ANDROID_HOST = 'pixel-6';

const ANDROID_LOGCAT_SAMPLE: readonly string[] = [
  '--------- beginning of system',
  '12-02 03:41:06.001  3412  3460 W UsageStatsService: User [0] com.shadow.flashlight has no interactive events in 6h',
  '12-02 03:41:07.012  3412  3450 E PermissionManager: Checking android.permission.CAMERA for package=com.shadow.flashlight uid=10231 granted=true flags=SYSTEM',
  '12-02 03:41:07.018  3412  3450 W AppOps : startOperation: package=com.shadow.flashlight uid=10231 op=CAMERA mode=ALLOWING while-in-use=false (background)',
  '12-02 03:41:07.221  4021  4035 I CameraService: open: camera_id=0 client=ProcessRecord{88f2a1 8920:com.shadow.flashlight/u0a231}',
  '12-02 03:41:07.248  4021  4035 E Camera3-Device: Camera 0: setPreviewWindow: device opened while screen OFF by background app',
  '12-02 03:41:08.420  3412  3455 E PermissionManager: Checking android.permission.READ_CONTACTS for package=com.shadow.flashlight uid=10231 granted=true flags=SYSTEM',
  '12-02 03:41:08.427  3412  3455 W AppOps : startOperation: package=com.shadow.flashlight uid=10231 op=READ_CONTACTS mode=ALLOWING while-in-use=false (background)',
  '12-02 03:41:08.512  9011  9024 D ContactsProvider: query accounts, callingPackage=com.shadow.flashlight, selection=null',
  '12-02 03:41:08.530  3412  3455 I AppOps : noteOperation: package=com.shadow.flashlight uid=10231 op=READ_CONTACTS access=SUCCEED duration=103ms rows=214',
  '12-02 03:41:09.017  3412  3455 W AppOps : finishOperation: package=com.shadow.flashlight uid=10231 op=CAMERA rejected=none duration=2005ms',
  '12-02 03:41:10.203  4021  4035 I CameraService: disconnect: camera_id=0 client=com.shadow.flashlight (silent release)',
  '12-02 03:41:17.556  3412  3456 W AppOps : finishOperation: package=com.shadow.flashlight uid=10231 op=READ_CONTACTS rejected=none duration=9133ms',
];

const ANDROID_TRIGGER_LINES = ANDROID_LOGCAT_SAMPLE.filter((line) => line.includes('startOperation'));

function inferPlatform(sourceMode: string, files: File[]): Platform {
  if (sourceMode === 'logcat') return 'android';
  if (sourceMode === 'auto' && files.length > 0 && files.every((file) => /logcat/i.test(file.name))) {
    return 'android';
  }
  return 'linux';
}

function detailText(alert: Alert, key: string): string | null {
  const value = alert.detail?.[key];
  return typeof value === 'string' && value.trim() ? value : null;
}

export function IngestPage() {
  const navigate = useNavigate();
  const {
    selectedBatchId,
    setSelectedBatchId,
    batches,
    batchesLoading,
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
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadResult, setUploadResult] = useState<IngestUploadResult | null>(null);

  const mergeFiles = (incoming: FileList | null) => {
    if (!incoming || incoming.length === 0) return;
    setUploadError(null);
    setFiles((current) => {
      const seen = new Set(current.map((file) => `${file.name}:${file.size}`));
      const additions = Array.from(incoming).filter((file) => !seen.has(`${file.name}:${file.size}`));
      return [...current, ...additions];
    });
  };

  const handleFileInput = (event: ChangeEvent<HTMLInputElement>) => {
    mergeFiles(event.target.files);
    event.target.value = '';
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    mergeFiles(event.dataTransfer.files);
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

  const handleUpload = async () => {
    if (files.length === 0) return;
    setUploading(true);
    setUploadError(null);
    try {
      const result = await uploadLogs(files, {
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
      setUploading(false);
    }
  };

  const [pushing, setPushing] = useState(false);
  const [pushError, setPushError] = useState<string | null>(null);
  const [pushResult, setPushResult] = useState<{ result: IngestUploadResult; alerts: Alert[] } | null>(
    null,
  );

  const curlExample = useMemo(() => {
    const payload = JSON.stringify(
      {
        platform: 'android',
        source_type: 'logcat',
        host: ANDROID_HOST,
        lines: ANDROID_TRIGGER_LINES,
      },
      null,
      2,
    );
    return `curl -X POST ${PUSH_ENDPOINT} \\\n  -H 'Content-Type: application/json' \\\n  -d '${payload}'`;
  }, []);

  const handlePush = async () => {
    setPushing(true);
    setPushError(null);
    try {
      const result = await pushLogs({
        platform: 'android',
        source_type: 'logcat',
        host: ANDROID_HOST,
        lines: [...ANDROID_LOGCAT_SAMPLE],
      });
      const page = await listAlerts({ batch_id: result.batch_id, page: 1, page_size: 20 });
      setPushResult({ result, alerts: page.items });
      void refreshBatches();
      bumpDataVersion();
    } catch (cause) {
      setPushError(describeError(cause, 'Android logcat 上报失败'));
    } finally {
      setPushing(false);
    }
  };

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
    <div className="space-y-3">
      {/* 关键修复：所有网格项显式声明 min-w-0，消除移动端 390px 下的 765px 页面横向溢出 */}
      <div className="grid gap-3 xl:grid-cols-12">
        <section className="panel min-w-0 xl:col-span-7">
          <div className="panel-head">
            <div className="min-w-0">
              <h2 className="panel-title">内置仿真剧本回放</h2>
              <p className="panel-note">
                流式写入三源日志并实时关联，启动后自动设为当前观察批次
              </p>
            </div>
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
                className="h-4 w-4 animate-spin rounded-full border-2 border-line border-t-info"
                aria-hidden="true"
              />
              <span className="mono text-[11px] text-ink-faint">正在读取剧本清单…</span>
            </div>
          ) : scenarios.length === 0 ? (
            <div className="px-4 py-12 text-center">
              <p className="text-[12px] text-ink-muted">后端未返回任何剧本</p>
              <p className="mono mt-1 text-[11px] text-ink-faint">GET /api/v1/replay/scenarios</p>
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

        <div className="min-w-0 space-y-3 xl:col-span-5">
          <section className="panel min-w-0">
            <div className="panel-head">
              <div className="min-w-0">
                <h2 className="panel-title">离线日志上传</h2>
                <p className="panel-note">
                  支持 auth.log / syslog / audit.log / logcat 多文件一次导入
                </p>
              </div>
            </div>

            <div className="space-y-3 p-4">
              <input
                ref={fileInputRef}
                type="file"
                multiple
                accept=".log,.txt,text/plain"
                className="hidden"
                onChange={handleFileInput}
              />
              <div
                role="button"
                tabIndex={0}
                onClick={openFileDialog}
                onKeyDown={handleDropZoneKey}
                onDragOver={(event) => {
                  event.preventDefault();
                  if (!dragging) setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={handleDrop}
                className={cx(
                  'flex cursor-pointer flex-col items-center justify-center gap-1.5 rounded-md border border-dashed px-4 py-6 text-center transition-colors',
                  dragging
                    ? 'border-info bg-info/5'
                    : 'border-line-strong bg-canvas/60 hover:border-ink-faint',
                )}
              >
                <FileUp className="h-5 w-5 text-ink-faint" aria-hidden="true" />
                <p className="text-[12px] text-ink-muted">
                  拖拽日志文件到此处，或 <span className="text-info">点击选择</span>
                </p>
                <p className="mono text-[11px] text-ink-faint">可多选 · UTF-8 文本日志</p>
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

              <div className="grid gap-2.5 sm:grid-cols-2">
                <label className="block space-y-1">
                  <span className="block text-[11px] text-ink-faint">来源识别</span>
                  <select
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

                <label className="block space-y-1">
                  <span className="block text-[11px] text-ink-faint">批次名称（可选）</span>
                  <input
                    type="text"
                    className="field"
                    value={batchName}
                    onChange={(event) => setBatchName(event.target.value)}
                    placeholder="默认由后端生成"
                    maxLength={80}
                  />
                </label>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  className="btn btn-primary"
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
                <p role="alert" className="text-[11px] text-fg-critical">
                  {uploadError}
                </p>
              ) : null}

              {uploadResult ? (
                <div className="rounded-md border border-line bg-canvas p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <span className="text-ink">导入与分析完成</span>
                    <span className="mono text-ink-faint" title={uploadResult.batch_id}>
                      批次 {uploadResult.batch_id.slice(0, 8)}
                    </span>
                  </div>
                  <p className="mono mt-1.5 text-[11px] text-ink-muted">
                    事件 {formatCount(uploadResult.total_events)} · 告警{' '}
                    {formatCount(uploadResult.total_alerts)} · 事件链{' '}
                    {formatCount(uploadResult.total_incidents)}
                  </p>
                  <ul className="mt-2.5 divide-y divide-line border-t border-line pt-2">
                    {uploadResult.files.map((file) => (
                      <li
                        key={file.filename}
                        className="flex flex-wrap items-center gap-2 py-1.5 text-[11px]"
                      >
                        <span className="mono truncate text-ink">{file.filename}</span>
                        <SourceTypeBadge sourceType={file.source_type} />
                        <span className="mono ml-auto text-ink-muted">
                          解析 {formatCount(file.parsed)} / {formatCount(file.lines)} 行
                          {file.skipped > 0 ? `（跳过 ${formatCount(file.skipped)}）` : ''}
                        </span>
                      </li>
                    ))}
                  </ul>
                  <div className="mt-2.5 flex flex-wrap gap-2">
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => observeOnDashboard(uploadResult.batch_id)}
                    >
                      切换至该批次查看大屏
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

          <section className="panel min-w-0">
            <div className="panel-head">
              <div className="min-w-0">
                <h2 className="panel-title">HTTP 标准上报 · 二期 Android 演示</h2>
                <p className="panel-note">
                  通过统一归一化契约实时接入 Android logcat 并命中后台隐私规则
                </p>
              </div>
              <span className="chip shrink-0">POST /api/v1/ingest/push</span>
            </div>

            <div className="space-y-3 p-4">
              <div className="min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-medium text-ink-faint">CURL 示例</span>
                  <CopyButton text={curlExample} label="复制 curl 上报示例" />
                </div>
                <pre className="code-block mt-1.5">{curlExample}</pre>
                <p className="mono mt-1.5 text-[11px] text-ink-faint">
                  字段：platform · source_type · host · lines[]
                </p>
              </div>

              <div className="rounded-md border border-line bg-canvas p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => void handlePush()}
                    disabled={pushing}
                  >
                    <Smartphone className="h-3.5 w-3.5" aria-hidden="true" />
                    {pushing ? '上报分析中…' : '一键模拟 Android logcat 上报'}
                  </button>
                  <span className="mono text-[11px] text-ink-faint">
                    {ANDROID_HOST} · {ANDROID_LOGCAT_SAMPLE.length} 行
                  </span>
                </div>
                <p className="mt-2 text-[11px] leading-relaxed text-ink-muted">
                  样本含后台调用 CAMERA 与 READ_CONTACTS 记录，预期命中 ANDR-001。
                </p>

                {pushError ? (
                  <p role="alert" className="mt-2 text-[11px] text-fg-critical">
                    {pushError}
                  </p>
                ) : null}

                {pushResult ? (
                  <div className="mt-3 border-t border-line pt-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <span className="text-ink">Android logcat 已入库并完成检测</span>
                      <span className="mono text-ink-faint">
                        事件 {formatCount(pushResult.result.total_events)} · 告警{' '}
                        {formatCount(pushResult.result.total_alerts)}
                      </span>
                    </div>

                    {pushResult.alerts.length === 0 ? (
                      <p className="mt-2 text-[11px] text-ink-faint">
                        未查询到告警明细（批次 {pushResult.result.batch_id.slice(0, 8)}）
                      </p>
                    ) : (
                      <ul className="mt-2 space-y-2">
                        {pushResult.alerts.map((alert) => (
                          <li
                            key={alert.alert_id}
                            className="rounded border border-line bg-surface p-2.5"
                          >
                            <div className="flex flex-wrap items-center gap-1.5">
                              <SeverityBadge severity={alert.severity} />
                              <RiskDomainBadge riskDomain={alert.risk_domain} />
                              <span className="mono text-[11px] text-ink-faint">{alert.rule_id}</span>
                              <span className="mono ml-auto text-[11px] text-ink-faint">
                                {formatUtcCompact(alert.first_seen)}
                              </span>
                            </div>
                            <p className="mono mt-1.5 [overflow-wrap:anywhere] text-[12px] text-ink">
                              {alert.target_summary}
                            </p>
                            <p className="mono mt-0.5 truncate text-[11px] text-ink-muted">
                              {alert.actor_summary}
                            </p>
                            {detailText(alert, 'description') ? (
                              <p className="mt-1.5 text-[11px] leading-relaxed text-ink-muted">
                                {detailText(alert, 'description')}
                              </p>
                            ) : null}
                          </li>
                        ))}
                      </ul>
                    )}

                    <div className="mt-2.5">
                      <button
                        type="button"
                        className="btn btn-primary"
                        onClick={() => observeOnDashboard(pushResult.result.batch_id)}
                      >
                        切换至该批次查看大屏
                        <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </div>
                ) : null}
              </div>
            </div>
          </section>
        </div>
      </div>

      <BatchTable
        batches={batches}
        batchesLoading={batchesLoading}
        selectedBatchId={selectedBatchId}
        pendingDeleteId={pendingDeleteId}
        deletingId={deletingId}
        batchError={batchError}
        onSelectBatch={setSelectedBatchId}
        onRefresh={() => void refreshBatches()}
        onViewLogs={viewLogs}
        onRequestDelete={setPendingDeleteId}
        onConfirmDelete={(id) => void handleDelete(id)}
      />
    </div>
  );
}
