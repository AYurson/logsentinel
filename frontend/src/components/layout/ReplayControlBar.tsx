import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, Pause, Play, Square } from 'lucide-react';
import { pauseReplay, resumeReplay, stopReplay } from '../../api/client';
import { useSoc } from '../../context/SocContext';
import { cx, formatCount } from '../../lib/format';

type ReplayAction = 'pause' | 'resume' | 'stop';

export function ReplayControlBar() {
  const { activeReplay, setActiveReplay, replayProgress } = useSoc();
  const [pending, setPending] = useState<ReplayAction | null>(null);
  const [error, setError] = useState<string | null>(null);

  const sessionId = activeReplay?.session_id ?? null;

  useEffect(() => {
    setPending(null);
    setError(null);
  }, [sessionId]);

  const isRunning = activeReplay?.status === 'running';
  const isPaused = activeReplay?.status === 'paused';

  if (!activeReplay || (!isRunning && !isPaused)) return null;

  const progress =
    replayProgress && replayProgress.session_id === activeReplay.session_id ? replayProgress : null;
  const processed = progress?.processed_lines ?? activeReplay.processed_lines;
  const total = progress?.total_lines ?? activeReplay.total_lines;
  const percent = total > 0 ? Math.min(100, (processed / total) * 100) : 0;

  const run = async (action: ReplayAction) => {
    setPending(action);
    setError(null);
    try {
      const session =
        action === 'pause'
          ? await pauseReplay(activeReplay.session_id)
          : action === 'resume'
            ? await resumeReplay(activeReplay.session_id)
            : await stopReplay(activeReplay.session_id);
      setActiveReplay(session);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '回放控制失败，请查看后端日志');
    } finally {
      setPending(null);
    }
  };

  return (
    <div
      className="replay-bar border-b border-line bg-surface px-4 py-2 lg:px-6"
      role="region"
      aria-label="实时回放控制"
    >
      <div className="mx-auto flex w-full max-w-[1680px] flex-wrap items-center gap-x-4 gap-y-2">
        <div className="flex items-center gap-2">
          <span className="relative flex h-2 w-2 shrink-0" aria-hidden="true">
            {isRunning ? (
              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-info opacity-60" />
            ) : null}
            <span
              className={cx(
                'relative inline-flex h-2 w-2 rounded-full',
                isRunning ? 'bg-info' : 'bg-ink-faint',
              )}
            />
          </span>
          <span className="text-[12px] text-ink">{isRunning ? '实时回放中' : '回放已暂停'}</span>
          <span className="mono hidden text-[11px] text-ink-faint sm:inline">
            {activeReplay.scenario_id}
          </span>
          <span className="chip">
            {activeReplay.speed === 0 ? '瞬时' : `×${activeReplay.speed}`}
          </span>
        </div>

        <div className="flex min-w-[200px] flex-1 items-center gap-3">
          <div
            className="h-1 flex-1 overflow-hidden rounded-full bg-line"
            role="progressbar"
            aria-label="回放进度"
            aria-valuemin={0}
            aria-valuemax={total}
            aria-valuenow={processed}
          >
            <div
              className={cx(
                'h-full rounded-full transition-[width] duration-300',
                isRunning ? 'bg-info' : 'bg-ink-muted',
              )}
              style={{ width: `${percent}%` }}
            />
          </div>
          <span className="mono shrink-0 text-[11px] text-ink-muted">
            {formatCount(processed)} / {formatCount(total)} 行
          </span>
          <span className="mono hidden shrink-0 text-[11px] text-ink-faint md:inline">
            {percent.toFixed(0)}%
          </span>
        </div>

        {progress ? (
          <span className="mono hidden shrink-0 text-[11px] text-ink-faint xl:inline">
            事件 {formatCount(progress.total_events)} · 告警 {formatCount(progress.total_alerts)}
          </span>
        ) : null}

        <div className="flex dark:flex-wrap items-center gap-1.5">
          {isRunning ? (
            <button
              type="button"
              className="btn"
              disabled={pending !== null}
              onClick={() => void run('pause')}
            >
              <Pause className="h-3.5 w-3.5" aria-hidden="true" />
              {pending === 'pause' ? '暂停中…' : '暂停'}
            </button>
          ) : (
            <button
              type="button"
              className="btn"
              disabled={pending !== null}
              onClick={() => void run('resume')}
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              {pending === 'resume' ? '恢复中…' : '恢复'}
            </button>
          )}
          <button
            type="button"
            className="btn"
            disabled={pending !== null}
            onClick={() => void run('stop')}
          >
            <Square className="h-3 w-3" aria-hidden="true" />
            {pending === 'stop' ? '停止中…' : '停止'}
          </button>
          <Link to="/ingest" className="btn btn-primary">
            日志接入与回放
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>
      </div>

      {error ? (
        <p role="alert" className="mx-auto mt-1.5 w-full max-w-[1680px] text-[11px] text-fg-critical">
          {error}
        </p>
      ) : null}
    </div>
  );
}
