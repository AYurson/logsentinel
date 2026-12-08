/**
 * 日志接入与回放（路由 `/ingest`）—— docs/plan-phase4.md Wave 2 Task C
 *
 * 三块能力，全部走真实接口，不预置任何「看起来有数据」的占位：
 * 1. 内置仿真剧本回放：`GET /api/v1/replay/scenarios` 加载清单，
 *    `POST /api/v1/replay/start` 启动后自动把全局「当前批次」切到新批次；
 * 2. 离线多文件上传：`POST /api/v1/ingest/upload` 同步完成解析、检测与关联；
 * 3. HTTP 标准上报：`POST /api/v1/ingest/push` + 一键 Android logcat 演示，
 *    用真实返回的 ANDR-001 告警证明二期扩展无需改动引擎。
 *
 * 底部历史批次表来自 `SocContext.batches`，支持设为当前观察批次、查看事件、
 * 导出报告与带二次确认的删除。
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ChangeEvent, DragEvent, KeyboardEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  Check,
  Copy,
  FileUp,
  Pause,
  Play,
  RefreshCw,
  Smartphone,
  Square,
  Trash2,
  X,
} from 'lucide-react';
import {
  deleteBatch,
  getReportExportUrl,
  listAlerts,
  listScenarios,
  pauseReplay,
  pushLogs,
  resumeReplay,
  stopReplay,
  uploadLogs,
} from '../api/client';
import { RiskDomainBadge, SeverityBadge, SourceTypeBadge } from '../components/soc/Badges';
import { useSoc } from '../context/SocContext';
import type {
  Alert,
  BatchSummary,
  IngestUploadResult,
  Platform,
  ReplayProgress,
  ReplaySession,
  ReplaySpeed,
  ScenarioManifest,
  SourceType,
} from '../types/api';

/* ------------------------------------------------------------------ */
/* 常量                                                                 */
/* ------------------------------------------------------------------ */

/** 剧本默认倍速：5x 兼顾「看得清实时推送」与「答辩不拖沓」。 */
const DEFAULT_SPEED: ReplaySpeed = 5;

const SPEED_OPTIONS: readonly { value: ReplaySpeed; label: string; hint: string }[] = [
  { value: 1, label: '1x', hint: '按原始时间流速回放' },
  { value: 5, label: '5x', hint: '5 倍速回放' },
  { value: 20, label: '20x', hint: '20 倍速回放' },
  { value: 0, label: '瞬时导入', hint: '同步全量导入，不等待' },
];

/** 上传来源模式：`auto` 交给后端按内容置信度 + 文件名识别。 */
const SOURCE_MODES: readonly { value: string; label: string }[] = [
  { value: 'auto', label: 'auto · 自动识别' },
  { value: 'auth', label: 'auth · 认证日志' },
  { value: 'syslog', label: 'syslog · 系统日志' },
  { value: 'auditd', label: 'auditd · 审计日志' },
  { value: 'logcat', label: 'logcat · Android 日志' },
];

/** 剧本清单里的文件名 → 日志源，用于行数组成条与配色。 */
const FILE_SOURCE: Record<string, SourceType> = {
  'auth.log': 'auth',
  auth: 'auth',
  secure: 'auth',
  syslog: 'syslog',
  messages: 'syslog',
  'audit.log': 'auditd',
  auditd: 'auditd',
  logcat: 'logcat',
};

const SOURCE_COLORS: Record<SourceType, string> = {
  auth: '#38BDF8',
  syslog: '#0EA5E9',
  auditd: '#94A3B8',
  logcat: '#2DD4BF',
};
const SOURCE_FALLBACK_COLOR = '#64748B';

/** 标准上报接口的规范地址（单端口演示与本地开发均适用）。 */
const PUSH_ENDPOINT = 'http://127.0.0.1:8000/api/v1/ingest/push';

/** Android 演示设备名，与 datasets/android_sample/sample_logcat.log 的语境一致。 */
const ANDROID_HOST = 'pixel-6';

/**
 * 「一键模拟 Android logcat 上报」使用的样本：截取自
 * `datasets/android_sample/sample_logcat.log` 中后台调用 CAMERA 与 READ_CONTACTS 的片段。
 * 其中两条 `startOperation ... mode=ALLOWING while-in-use=false (background)`
 * 会被 AndroidLogcatParser 归一化为后台成功的 permission_use 事件并命中 ANDR-001。
 */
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

/** curl 示例只放真正触发 ANDR-001 的两行，便于直接复制验证。 */
const ANDROID_TRIGGER_LINES = ANDROID_LOGCAT_SAMPLE.filter((line) => line.includes('startOperation'));

const BATCH_MODE_LABELS: Record<BatchSummary['mode'], string> = {
  upload: '上传',
  replay: '回放',
  push: '推送',
};

const BATCH_STATUS_META: Record<BatchSummary['status'], { label: string; dot: string }> = {
  pending: { label: '排队中', dot: 'bg-ink-faint' },
  running: { label: '运行中', dot: 'bg-info' },
  completed: { label: '已完成', dot: 'bg-baseline' },
  failed: { label: '失败', dot: 'bg-security-critical' },
  stopped: { label: '已停止', dot: 'bg-ink-muted' },
};

type ControlAction = 'pause' | 'resume' | 'stop';

/* ------------------------------------------------------------------ */
/* 工具函数                                                             */
/* ------------------------------------------------------------------ */

type ClassValue = string | false | null | undefined;

function cx(...parts: ClassValue[]): string {
  return parts.filter((part): part is string => typeof part === 'string' && part.length > 0).join(' ');
}

function pad(value: number): string {
  return String(value).padStart(2, '0');
}

function formatCount(value: number): string {
  return Number.isFinite(value) ? Math.round(value).toLocaleString('en-US') : '0';
}

function formatUtcStamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return `${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(date.getUTCHours())}:${pad(
    date.getUTCMinutes(),
  )}:${pad(date.getUTCSeconds())}`;
}

function formatBytes(size: number): string {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
}

function errorText(cause: unknown, fallback: string): string {
  return cause instanceof Error && cause.message ? cause.message : fallback;
}

function fileColor(filename: string): string {
  const sourceType = FILE_SOURCE[filename.toLowerCase()];
  return sourceType ? SOURCE_COLORS[sourceType] : SOURCE_FALLBACK_COLOR;
}

/** logcat 属于 Android 平台；显式指定或全部文件名含 logcat 时按 android 记批次。 */
function inferPlatform(sourceMode: string, files: File[]): Platform {
  if (sourceMode === 'logcat') return 'android';
  if (sourceMode === 'auto' && files.length > 0 && files.every((file) => /logcat/i.test(file.name))) {
    return 'android';
  }
  return 'linux';
}

function isBaselineScenario(scenario: ScenarioManifest): boolean {
  if (typeof scenario.is_baseline === 'boolean') return scenario.is_baseline;
  return scenario.expected_alerts.length === 0 && scenario.expected_incidents === 0;
}

/** 从 `Alert.detail` 里安全取一段文本（后端渲染后的规则描述）。 */
function detailText(alert: Alert, key: string): string | null {
  const value = alert.detail?.[key];
  return typeof value === 'string' && value.trim() ? value : null;
}

async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // 继续走 execCommand 兜底
  }
  try {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', 'true');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}

/* ------------------------------------------------------------------ */
/* 剧本卡片                                                             */
/* ------------------------------------------------------------------ */

interface ScenarioCardProps {
  scenario: ScenarioManifest;
  speed: ReplaySpeed;
  onSpeedChange: (speed: ReplaySpeed) => void;
  onStart: () => void;
  starting: boolean;
  /** 另一套剧本正在回放时禁止再起一场，避免两路进度互相干扰 */
  startDisabled: boolean;
  session: ReplaySession | null;
  progress: ReplayProgress | null;
  sessionBatch: BatchSummary | null;
  controlPending: ControlAction | null;
  onControl: (action: ControlAction) => void;
}

function ScenarioCard({
  scenario,
  speed,
  onSpeedChange,
  onStart,
  starting,
  startDisabled,
  session,
  progress,
  sessionBatch,
  controlPending,
  onControl,
}: ScenarioCardProps) {
  const composition = Object.entries(scenario.line_counts).filter(
    ([filename, lines]) => filename !== 'total' && lines > 0,
  );
  const totalLines =
    scenario.line_counts.total ?? composition.reduce((sum, [, lines]) => sum + lines, 0);

  const isRunning = session?.status === 'running';
  const isPaused = session?.status === 'paused';
  const isLive = isRunning || isPaused;
  const isFinished = session != null && !isLive;

  const processed = progress?.processed_lines ?? session?.processed_lines ?? 0;
  const total = progress?.total_lines ?? session?.total_lines ?? 0;
  const percent = total > 0 ? Math.min(100, Math.round((processed / total) * 100)) : 0;
  const events = progress?.total_events ?? sessionBatch?.total_events ?? null;
  const alerts = progress?.total_alerts ?? sessionBatch?.total_alerts ?? null;

  const finishedLabel =
    session?.status === 'completed' ? '已完成' : session?.status === 'failed' ? '失败' : '已停止';

  return (
    <article
      className={cx(
        'p-4 transition-colors',
        isLive ? 'bg-surface-raised/40' : undefined,
      )}
    >
      {/* 标题行 */}
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-[13px] font-medium text-ink">{scenario.title}</h3>
            {isBaselineScenario(scenario) ? (
              <span className="inline-flex items-center gap-1 rounded border border-baseline/40 bg-baseline/10 px-1.5 py-0.5 text-[11px] font-medium leading-none text-emerald-300">
                <span className="h-1.5 w-1.5 rounded-full bg-baseline" aria-hidden="true" />
                零误报基线验证
              </span>
            ) : null}
          </div>
          <p className="mono mt-1 text-[11px] text-ink-faint">{scenario.scenario_id}</p>
        </div>
        <span className="mono shrink-0 text-[11px] text-ink-muted">
          {formatCount(totalLines)} 行
        </span>
      </div>

      <p className="mt-2 text-[12px] leading-relaxed text-ink-muted">{scenario.description}</p>

      {/* 行数组成：一条比例条 + 等宽数字，避免再开一张小图 */}
      <div className="mt-3">
        <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-surface-raised">
          {composition.map(([filename, lines]) => (
            <span
              key={filename}
              style={{
                width: `${totalLines > 0 ? (lines / totalLines) * 100 : 0}%`,
                backgroundColor: fileColor(filename),
              }}
              title={`${filename} · ${formatCount(lines)} 行`}
            />
          ))}
        </div>
        <dl className="mono mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px]">
          {composition.map(([filename, lines]) => (
            <div key={filename} className="flex items-center gap-1.5">
              <dt className="flex items-center gap-1.5 text-ink-muted">
                <span
                  className="h-2 w-2 shrink-0 rounded-sm"
                  style={{ backgroundColor: fileColor(filename) }}
                  aria-hidden="true"
                />
                {filename}
              </dt>
              <dd className="text-ink">{formatCount(lines)}</dd>
            </div>
          ))}
          <div className="flex items-center gap-1.5">
            <dt className="text-ink-faint">合计</dt>
            <dd className="text-ink">{formatCount(totalLines)}</dd>
          </div>
        </dl>
      </div>

      {/* 预期触发规则 */}
      <div className="mt-3 flex flex-wrap items-center gap-1.5">
        <span className="eyebrow">预期触发</span>
        {scenario.expected_alerts.length > 0 ? (
          scenario.expected_alerts.map((ruleId) => (
            <span key={ruleId} className="chip">
              {ruleId}
            </span>
          ))
        ) : (
          <span className="text-[11px] text-emerald-300">零告警</span>
        )}
        <span className="mono ml-auto text-[11px] text-ink-faint">
          预期事件链 {formatCount(scenario.expected_incidents)}
        </span>
      </div>

      {/* 控制区：回放中展示进度与暂停 / 恢复 / 停止，否则展示倍速与启动 */}
      {isLive ? (
        <div className="mt-3 rounded-md border border-line bg-canvas px-3 py-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <span className="flex items-center gap-1.5 text-ink">
              <span
                className={cx(
                  'h-1.5 w-1.5 rounded-full',
                  isRunning ? 'animate-pulse bg-info' : 'bg-caution',
                )}
                aria-hidden="true"
              />
              {isRunning ? '回放中' : '已暂停'}
              <span className="mono text-ink-faint">
                · {session?.speed === 0 ? '瞬时' : `${session?.speed}x`}
              </span>
            </span>
            <span className="mono text-ink-muted">
              {formatCount(processed)} / {formatCount(total)} 行 · {percent}%
            </span>
          </div>

          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-surface-raised">
            <div
              className="h-full rounded-full bg-info transition-[width] duration-300"
              style={{ width: `${percent}%` }}
            />
          </div>

          <div className="mt-2.5 flex flex-wrap items-center gap-2">
            <span className="mono text-[11px] text-ink-muted">
              事件 {events == null ? '—' : formatCount(events)} · 告警{' '}
              {alerts == null ? '—' : formatCount(alerts)}
            </span>
            <div className="ml-auto flex items-center gap-1.5">
              {isRunning ? (
                <button
                  type="button"
                  className="btn"
                  onClick={() => onControl('pause')}
                  disabled={controlPending !== null}
                >
                  <Pause className="h-3.5 w-3.5" aria-hidden="true" />
                  {controlPending === 'pause' ? '暂停中…' : '暂停'}
                </button>
              ) : (
                <button
                  type="button"
                  className="btn"
                  onClick={() => onControl('resume')}
                  disabled={controlPending !== null}
                >
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  {controlPending === 'resume' ? '恢复中…' : '恢复'}
                </button>
              )}
              <button
                type="button"
                className="btn"
                onClick={() => onControl('stop')}
                disabled={controlPending !== null}
              >
                <Square className="h-3 w-3" aria-hidden="true" />
                {controlPending === 'stop' ? '停止中…' : '停止'}
              </button>
              <Link to="/" className="btn btn-primary">
                查看大屏
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
            </div>
          </div>

          <p className="mono mt-2 text-[10px] text-ink-faint">
            已自动切换为当前观察批次 {session?.batch_id.slice(0, 8)}
          </p>
        </div>
      ) : (
        <div className="mt-3 space-y-2">
          {isFinished ? (
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-ink-muted">
              <span className="mono">
                {finishedLabel} · {formatCount(processed)} / {formatCount(total)} 行
              </span>
              <span className="mono">
                事件 {events == null ? '—' : formatCount(events)} · 告警{' '}
                {alerts == null ? '—' : formatCount(alerts)}
              </span>
              <Link to="/" className="ml-auto text-info hover:underline">
                查看该批次大屏 →
              </Link>
            </div>
          ) : null}

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1" role="group" aria-label="回放倍速">
              {SPEED_OPTIONS.map((option) => (
                <button
                  key={option.value}
                  type="button"
                  title={option.hint}
                  aria-pressed={speed === option.value}
                  onClick={() => onSpeedChange(option.value)}
                  className={cx('btn', speed === option.value && 'btn-active')}
                >
                  {option.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              className="btn btn-primary ml-auto"
              onClick={onStart}
              disabled={starting || startDisabled}
              title={startDisabled ? '已有剧本正在回放，请先停止' : undefined}
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              {starting ? '正在启动…' : isFinished ? '再次回放' : '启动回放'}
            </button>
          </div>
        </div>
      )}
    </article>
  );
}

/* ------------------------------------------------------------------ */
/* 页面                                                                 */
/* ------------------------------------------------------------------ */

export function IngestPage() {
  const navigate = useNavigate();
  const {
    batches,
    batchesLoading,
    refreshBatches,
    selectedBatchId,
    setSelectedBatchId,
    activeReplay,
    setActiveReplay,
    replayProgress,
    startScenarioReplay,
    bumpDataVersion,
  } = useSoc();

  /* ---------------------------- 剧本回放 ---------------------------- */

  const [scenarios, setScenarios] = useState<ScenarioManifest[]>([]);
  const [scenariosLoading, setScenariosLoading] = useState(true);
  const [scenariosError, setScenariosError] = useState<string | null>(null);
  const [scenarioToken, setScenarioToken] = useState(0);
  const [speeds, setSpeeds] = useState<Record<string, ReplaySpeed>>({});
  const [startingId, setStartingId] = useState<string | null>(null);
  const [controlPending, setControlPending] = useState<ControlAction | null>(null);
  const [replayError, setReplayError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setScenariosLoading(true);
    listScenarios()
      .then((items) => {
        if (cancelled) return;
        setScenarios(items);
        setScenariosError(null);
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        setScenariosError(errorText(cause, '剧本清单加载失败'));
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
      setStartingId(scenario.scenario_id);
      setReplayError(null);
      try {
        const session = await startScenarioReplay(
          scenario.scenario_id,
          speeds[scenario.scenario_id] ?? DEFAULT_SPEED,
        );
        // 新批次立刻成为全局观察口径，大屏 / 事件 / 日志页同步收窄
        setSelectedBatchId(session.batch_id);
        void refreshBatches();
      } catch (cause) {
        setReplayError(errorText(cause, '启动回放失败'));
      } finally {
        setStartingId(null);
      }
    },
    [refreshBatches, setSelectedBatchId, speeds, startScenarioReplay],
  );

  const handleControl = useCallback(
    async (action: ControlAction) => {
      if (!activeReplay) return;
      setControlPending(action);
      setReplayError(null);
      try {
        const session =
          action === 'pause'
            ? await pauseReplay(activeReplay.session_id)
            : action === 'resume'
              ? await resumeReplay(activeReplay.session_id)
              : await stopReplay(activeReplay.session_id);
        setActiveReplay(session);
        if (action === 'stop') void refreshBatches();
      } catch (cause) {
        setReplayError(errorText(cause, '回放控制失败'));
      } finally {
        setControlPending(null);
      }
    },
    [activeReplay, refreshBatches, setActiveReplay],
  );

  /* ---------------------------- 文件上传 ---------------------------- */

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [sourceMode, setSourceMode] = useState('auto');
  const [batchName, setBatchName] = useState('');
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadResult, setUploadResult] = useState<IngestUploadResult | null>(null);

  const appendFiles = useCallback((incoming: File[]) => {
    setFiles((current) => {
      const seen = new Set(current.map((file) => `${file.name}:${file.size}`));
      const next = [...current];
      for (const file of incoming) {
        const key = `${file.name}:${file.size}`;
        if (seen.has(key)) continue;
        seen.add(key);
        next.push(file);
      }
      return next;
    });
    setUploadError(null);
  }, []);

  const handleFileInput = (event: ChangeEvent<HTMLInputElement>) => {
    appendFiles(Array.from(event.target.files ?? []));
    event.target.value = '';
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    appendFiles(Array.from(event.dataTransfer.files ?? []));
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
      setUploadError(errorText(cause, '日志上传失败'));
    } finally {
      setUploading(false);
    }
  };

  /* ------------------------ HTTP 上报 / Android ------------------------ */

  const [pushing, setPushing] = useState(false);
  const [pushError, setPushError] = useState<string | null>(null);
  const [pushResult, setPushResult] = useState<{ result: IngestUploadResult; alerts: Alert[] } | null>(
    null,
  );
  const [copied, setCopied] = useState(false);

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

  const handleCopy = async () => {
    const ok = await copyToClipboard(curlExample);
    setCopied(ok);
    window.setTimeout(() => setCopied(false), 2_000);
  };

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
      // push 只返回计数，告警明细再按新批次查一次，直接展示真实 ANDR-001 结果
      const page = await listAlerts({ batch_id: result.batch_id, page: 1, page_size: 20 });
      setPushResult({ result, alerts: page.items });
      void refreshBatches();
      bumpDataVersion();
    } catch (cause) {
      setPushError(errorText(cause, 'Android logcat 上报失败'));
    } finally {
      setPushing(false);
    }
  };

  /* ---------------------------- 历史批次 ---------------------------- */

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
      setBatchError(errorText(cause, '删除批次失败'));
    } finally {
      setDeletingId(null);
    }
  };

  const observeOnDashboard = (batchId: string) => {
    setSelectedBatchId(batchId);
    navigate('/');
  };

  /** 日志检索页按全局「当前批次」收窄口径，这里只需切换批次再跳转。 */
  const viewEvents = (batchId: string) => {
    setSelectedBatchId(batchId);
    navigate('/logs');
  };

  /* ------------------------------ 渲染 ------------------------------ */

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
      <div className="grid gap-3 xl:grid-cols-12">
        {/* 左：内置仿真剧本 */}
        <section className="panel xl:col-span-7">
          <div className="panel-head">
            <div className="min-w-0">
              <h2 className="panel-title">内置仿真剧本回放</h2>
              <p className="panel-note">
                回放按剧本时间戳流式写入三源日志，规则命中与事件链关联实时落库；启动后自动切换为当前观察批次
              </p>
            </div>
            <span className="mono shrink-0 text-[11px] text-ink-faint">
              {scenariosLoading ? '加载中…' : `${scenarios.length} 套剧本`}
            </span>
          </div>

          {scenariosError ? (
            <div className="flex flex-wrap items-center gap-2 px-4 py-3 text-[11px] text-security-critical">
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
            <p className="border-b border-line px-4 py-2 text-[11px] text-security-critical">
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
              <p className="mono mt-1 text-[11px] text-ink-faint">
                GET /api/v1/replay/scenarios
              </p>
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

        {/* 右：上传 + HTTP 上报 */}
        <div className="space-y-3 xl:col-span-5">
          <section className="panel">
            <div className="panel-head">
              <div className="min-w-0">
                <h2 className="panel-title">离线日志上传</h2>
                <p className="panel-note">
                  支持 auth.log / syslog / audit.log / logcat，多文件一次导入，同步完成解析、检测与关联
                </p>
              </div>
            </div>

            <div className="space-y-3 p-4">
              {/* 隐藏输入框放在拖拽区之外：input.click() 会冒泡回父级，否则会递归触发 */}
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
                          setFiles((current) =>
                            current.filter((item) => item !== file),
                          )
                        }
                      >
                        <X className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </li>
                  ))}
                </ul>
              ) : null}

              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block">
                  <span className="eyebrow">来源模式</span>
                  <select
                    className="field mt-1"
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
                <label className="block">
                  <span className="eyebrow">批次名称（可选）</span>
                  <input
                    className="field mt-1"
                    value={batchName}
                    onChange={(event) => setBatchName(event.target.value)}
                    placeholder="默认取首个文件名"
                  />
                </label>
              </div>

              {uploadError ? (
                <p className="text-[11px] text-security-critical">{uploadError}</p>
              ) : null}

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => void handleUpload()}
                  disabled={files.length === 0 || uploading}
                >
                  <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
                  {uploading
                    ? '正在导入…'
                    : files.length > 0
                      ? `导入并分析（${files.length} 个文件）`
                      : '导入并分析'}
                </button>
                {files.length > 0 ? (
                  <button type="button" className="btn" onClick={clearFiles} disabled={uploading}>
                    清空
                  </button>
                ) : null}
                <span className="mono ml-auto hidden text-[10px] text-ink-faint sm:inline">
                  POST /api/v1/ingest/upload
                </span>
              </div>

              {uploadResult ? (
                <div className="rounded-md border border-line bg-canvas p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[12px] font-medium text-ink">导入完成</span>
                    <span className="mono text-[10px] text-ink-faint" title={uploadResult.batch_id}>
                      {uploadResult.batch_id.slice(0, 8)}
                    </span>
                    <span className="mono ml-auto text-[11px] text-ink-muted">
                      事件 {formatCount(uploadResult.total_events)} · 告警{' '}
                      {formatCount(uploadResult.total_alerts)} · 事件链{' '}
                      {formatCount(uploadResult.total_incidents)}
                    </span>
                  </div>

                  {/* 每文件一张明细卡片：来源识别结果 + parsed / skipped */}
                  <ul className="mt-2 space-y-1.5">
                    {uploadResult.files.map((file) => (
                      <li
                        key={file.filename}
                        className="flex flex-wrap items-center gap-2 rounded border border-line bg-surface px-2.5 py-1.5 text-[11px]"
                      >
                        <span className="mono truncate text-ink" title={file.filename}>
                          {file.filename}
                        </span>
                        <SourceTypeBadge sourceType={file.source_type} />
                        <span className="mono ml-auto text-ink-muted">
                          {formatCount(file.lines)} 行 · 解析 {formatCount(file.parsed)} · 跳过{' '}
                          {formatCount(file.skipped)}
                        </span>
                      </li>
                    ))}
                  </ul>

                  <div className="mt-2.5">
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => observeOnDashboard(uploadResult.batch_id)}
                    >
                      切换至该批次查看大屏
                      <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </div>
                </div>
              ) : null}
            </div>
          </section>

          <section className="panel">
            <div className="panel-head">
              <div className="min-w-0">
                <h2 className="panel-title">HTTP 标准上报 · 二期 Android 演示</h2>
                <p className="panel-note">
                  采集器与 Android 端统一走同一接口，进入与上传完全相同的解析、检测与关联链路
                </p>
              </div>
            </div>

            <div className="space-y-3 p-4">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="eyebrow">curl 示例</span>
                  <button type="button" className="btn" onClick={() => void handleCopy()}>
                    {copied ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-baseline" aria-hidden="true" />
                        已复制
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                        复制
                      </>
                    )}
                  </button>
                </div>
                <pre className="code-block mt-1.5">{curlExample}</pre>
                <p className="mono mt-1.5 text-[10px] text-ink-faint">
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
                    {pushing ? '正在上报…' : '一键模拟 Android logcat 上报'}
                  </button>
                  <span className="mono text-[11px] text-ink-faint">
                    {ANDROID_HOST} · {ANDROID_LOGCAT_SAMPLE.length} 行
                  </span>
                </div>
                <p className="mt-2 text-[11px] leading-relaxed text-ink-muted">
                  样本为后台状态下成功调用 CAMERA 与 READ_CONTACTS 的 AppOps 记录，预期命中
                  ANDR-001：二期只新增解析器与 YAML 规则，检测引擎零改动。
                </p>

                {pushError ? (
                  <p className="mt-2 text-[11px] text-security-critical">{pushError}</p>
                ) : null}

                {pushResult ? (
                  <div className="mt-3 border-t border-line pt-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[12px] font-medium text-ink">上报完成</span>
                      <span
                        className="mono text-[10px] text-ink-faint"
                        title={pushResult.result.batch_id}
                      >
                        {pushResult.result.batch_id.slice(0, 8)}
                      </span>
                      <span className="mono ml-auto text-[11px] text-ink-muted">
                        事件 {formatCount(pushResult.result.total_events)} · 告警{' '}
                        {formatCount(pushResult.result.total_alerts)} · 事件链{' '}
                        {formatCount(pushResult.result.total_incidents)}
                      </span>
                    </div>

                    {pushResult.alerts.length === 0 ? (
                      <p className="mt-2 text-[11px] text-ink-muted">
                        本次上报未触发告警，请检查规则 ANDR-001 是否被停用
                      </p>
                    ) : (
                      <ul className="mt-2 space-y-2">
                        {pushResult.alerts.map((alert) => (
                          <li
                            key={alert.alert_id}
                            className="rounded border border-line bg-surface p-2.5"
                          >
                            <div className="flex flex-wrap items-center gap-2">
                              <SeverityBadge severity={alert.severity} />
                              <RiskDomainBadge riskDomain={alert.risk_domain} />
                              <span className="mono text-[11px] text-ink-faint">{alert.rule_id}</span>
                              <span className="mono ml-auto text-[11px] text-ink-faint">
                                {formatUtcStamp(alert.first_seen)}
                              </span>
                            </div>
                            <p className="mono mt-1.5 text-[12px] text-ink">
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

      {/* 底部：历史分析批次 */}
      <section className="panel">
        <div className="panel-head">
          <div className="min-w-0">
            <h2 className="panel-title">历史分析批次</h2>
            <p className="panel-note">
              设为当前后，全站各页面按该批次收窄统计口径；删除会连同其事件、告警与事件链一并清除
            </p>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              className="btn"
              onClick={() => setSelectedBatchId(null)}
              disabled={selectedBatchId === null}
            >
              全部批次
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => void refreshBatches()}
              disabled={batchesLoading}
            >
              <RefreshCw
                className={cx('h-3.5 w-3.5', batchesLoading && 'animate-spin')}
                aria-hidden="true"
              />
              刷新
            </button>
          </div>
        </div>

        {batchError ? (
          <p className="border-b border-line px-4 py-2 text-[11px] text-security-critical">
            {batchError}
          </p>
        ) : null}

        {batches.length === 0 ? (
          <div className="px-4 py-12 text-center">
            <p className="text-[12px] text-ink-muted">
              {batchesLoading ? '正在读取批次列表…' : '暂无历史批次'}
            </p>
            <p className="mt-1 text-[11px] text-ink-faint">
              启动上方剧本回放或上传日志后，批次会出现在这里
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[960px] border-collapse">
              <thead>
                <tr className="border-b border-line">
                  <th className="table-head">批次</th>
                  <th className="table-head">模式</th>
                  <th className="table-head">平台</th>
                  <th className="table-head">状态</th>
                  <th className="table-head text-right">事件</th>
                  <th className="table-head text-right">告警</th>
                  <th className="table-head text-right">创建时间（UTC）</th>
                  <th className="table-head">操作</th>
                </tr>
              </thead>
              <tbody>
                {batches.map((batch) => {
                  const isSelected = batch.batch_id === selectedBatchId;
                  const status = BATCH_STATUS_META[batch.status];
                  const isConfirming = pendingDeleteId === batch.batch_id;
                  return (
                    <tr
                      key={batch.batch_id}
                      className={cx(
                        'border-b border-line transition-colors last:border-b-0',
                        isSelected ? 'bg-surface-raised/40' : 'hover:bg-surface-raised/30',
                      )}
                    >
                      <td className="table-cell">
                        <div className="flex items-center gap-2">
                          <span className="max-w-[280px] truncate text-ink" title={batch.name}>
                            {batch.name}
                          </span>
                          {isSelected ? (
                            <span className="chip border-info/40 text-info">当前</span>
                          ) : null}
                        </div>
                        <p className="mono mt-0.5 text-[10px] text-ink-faint" title={batch.batch_id}>
                          {batch.batch_id}
                        </p>
                      </td>
                      <td className="table-cell">
                        <span className="chip">{BATCH_MODE_LABELS[batch.mode]}</span>
                      </td>
                      <td className="table-cell mono text-[11px] text-ink-muted">
                        {batch.platform}
                      </td>
                      <td className="table-cell">
                        <span className="flex items-center gap-1.5">
                          <span
                            className={cx('h-1.5 w-1.5 shrink-0 rounded-full', status.dot)}
                            aria-hidden="true"
                          />
                          <span className="text-[11px] text-ink-muted">{status.label}</span>
                        </span>
                      </td>
                      <td className="table-cell mono text-right">
                        {formatCount(batch.total_events)}
                      </td>
                      <td className="table-cell mono text-right">
                        {formatCount(batch.total_alerts)}
                      </td>
                      <td className="table-cell mono text-right text-[11px] text-ink-muted">
                        {formatUtcStamp(batch.created_at)}
                      </td>
                      <td className="table-cell">
                        {isConfirming ? (
                          <div className="flex items-center gap-1.5">
                            <span className="text-[11px] text-ink-muted">确认删除该批次？</span>
                            <button
                              type="button"
                              className="btn border-security-critical/40 text-security-critical"
                              onClick={() => void handleDelete(batch.batch_id)}
                              disabled={deletingId === batch.batch_id}
                            >
                              {deletingId === batch.batch_id ? '删除中…' : '确认删除'}
                            </button>
                            <button
                              type="button"
                              className="btn"
                              onClick={() => setPendingDeleteId(null)}
                              disabled={deletingId === batch.batch_id}
                            >
                              取消
                            </button>
                          </div>
                        ) : (
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              className={cx('btn', isSelected && 'btn-active')}
                              onClick={() => setSelectedBatchId(batch.batch_id)}
                              disabled={isSelected}
                            >
                              {isSelected ? '当前观察' : '设为当前'}
                            </button>
                            <button
                              type="button"
                              className="btn"
                              onClick={() => viewEvents(batch.batch_id)}
                            >
                              查看事件
                            </button>
                            <a
                              className="btn"
                              href={getReportExportUrl({
                                format: 'markdown',
                                batch_id: batch.batch_id,
                              })}
                              title="导出该批次的 Markdown 审计报告"
                            >
                              MD
                            </a>
                            <a
                              className="btn"
                              href={getReportExportUrl({ format: 'html', batch_id: batch.batch_id })}
                              title="导出该批次的 HTML 审计报告"
                            >
                              HTML
                            </a>
                            <button
                              type="button"
                              className="btn"
                              onClick={() => setPendingDeleteId(batch.batch_id)}
                              aria-label={`删除批次 ${batch.name}`}
                            >
                              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                              删除
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
