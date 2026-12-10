import { Link } from 'react-router-dom';
import { ArrowRight, Pause, Play, Square } from 'lucide-react';
import { cx, formatCount } from '../../lib/format';
import { SOURCE_FALLBACK_COLOR, sourceColorOf } from '../../theme/chart';
import type {
  BatchSummary,
  ReplayProgress,
  ReplaySession,
  ReplaySpeed,
  ScenarioManifest,
  SourceType,
} from '../../types/api';

const DEFAULT_SPEED: ReplaySpeed = 5;

const SPEED_OPTIONS: readonly { value: ReplaySpeed; label: string; hint: string }[] = [
  { value: 1, label: '1x', hint: '按原始时间流速回放' },
  { value: 5, label: '5x', hint: '5 倍速回放' },
  { value: 20, label: '20x', hint: '20 倍速回放' },
  { value: 0, label: '瞬时导入', hint: '同步全量导入，不等待' },
];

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

function fileColor(filename: string): string {
  const sourceType = FILE_SOURCE[filename.toLowerCase()];
  return sourceType ? sourceColorOf(sourceType) : SOURCE_FALLBACK_COLOR;
}

function isBaselineScenario(scenario: ScenarioManifest): boolean {
  if (typeof scenario.is_baseline === 'boolean') return scenario.is_baseline;
  return scenario.expected_alerts.length === 0 && scenario.expected_incidents === 0;
}

export type ControlAction = 'pause' | 'resume' | 'stop';

export interface ScenarioCardProps {
  scenario: ScenarioManifest;
  speed: ReplaySpeed;
  onSpeedChange: (speed: ReplaySpeed) => void;
  onStart: () => void;
  starting: boolean;
  startDisabled: boolean;
  session: ReplaySession | null;
  progress: ReplayProgress | null;
  sessionBatch: BatchSummary | null;
  controlPending: ControlAction | null;
  onControl: (action: ControlAction) => void;
}

export function ScenarioCard({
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
    <article className={cx('p-4 transition-colors', isLive && 'bg-surface-raised/40')}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-[13px] font-medium text-ink">{scenario.title}</h3>
            {isBaselineScenario(scenario) ? (
              <span className="inline-flex items-center gap-1 rounded border border-baseline/40 bg-baseline/10 px-1.5 py-0.5 text-[11px] font-medium leading-none text-fg-baseline">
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

      <div className="mt-3 flex flex-wrap items-center gap-1.5">
        <span className="text-[11px] text-ink-faint">预期触发</span>
        {scenario.expected_alerts.length > 0 ? (
          scenario.expected_alerts.map((ruleId) => (
            <span key={ruleId} className="chip">
              {ruleId}
            </span>
          ))
        ) : (
          <span className="text-[11px] text-fg-baseline">零告警</span>
        )}
        <span className="mono ml-auto text-[11px] text-ink-faint">
          预期事件链 {formatCount(scenario.expected_incidents)}
        </span>
      </div>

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
            <div className="ml-auto flex flex-wrap items-center gap-1.5">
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

          <p className="mono mt-2 text-[11px] text-ink-faint">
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
            <div className="flex flex-wrap items-center gap-1" role="group" aria-label="回放倍速">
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

export { DEFAULT_SPEED };
