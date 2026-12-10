import { useMemo } from 'react';
import { CopyButton } from '../../components/ui/CopyButton';
import { escapeRegExp } from '../../lib/evidence';
import { cx } from '../../lib/format';
import type { NormalizedEvent } from '../../types/api';

const METADATA_PRIORITY = [
  'syscall',
  'tty',
  'proctitle',
  'command',
  'background',
  'exe',
  'cwd',
  'uid',
  'auid',
  'ses',
  'port',
  'foreground',
];

function orderMetadata(metadata: Record<string, unknown>): [string, unknown][] {
  const entries = Object.entries(metadata ?? {});
  const rank = (key: string) => {
    const index = METADATA_PRIORITY.indexOf(key);
    return index === -1 ? METADATA_PRIORITY.length : index;
  };
  return entries.sort(([a], [b]) => {
    const diff = rank(a) - rank(b);
    return diff !== 0 ? diff : a.localeCompare(b, 'en');
  });
}

function formatMetadataValue(value: unknown): { text: string; tone: string } {
  if (value === null) return { text: 'null', tone: 'text-ink-faint' };
  if (typeof value === 'boolean') {
    return { text: value ? 'true' : 'false', tone: value ? 'text-ink' : 'text-ink-faint' };
  }
  if (typeof value === 'number') return { text: String(value), tone: 'text-ink' };
  if (typeof value === 'string') return { text: value === '' ? '""' : value, tone: 'text-ink' };
  try {
    return { text: JSON.stringify(value), tone: 'text-ink-muted' };
  } catch {
    return { text: String(value), tone: 'text-ink-muted' };
  }
}

export function HighlightedText({ text, keyword }: { text: string; keyword: string }) {
  const needle = keyword.trim();
  if (!needle) return <>{text}</>;
  const parts = text.split(new RegExp(`(${escapeRegExp(needle)})`, 'gi'));
  return (
    <>
      {parts.map((part, index) =>
        part.toLowerCase() === needle.toLowerCase() ? (
          <mark key={index} className="rounded-sm bg-info/20 text-ink">
            {part}
          </mark>
        ) : (
          <span key={index}>{part}</span>
        ),
      )}
    </>
  );
}

export function ActorCell({ event, keyword }: { event: NormalizedEvent; keyword: string }) {
  const user = event.actor_user;
  const process = event.actor_process;
  if (!user && !process) {
    return <span className="text-ink-faint">—</span>;
  }
  return (
    <span className="flex min-w-0 items-center gap-1" title={`${user ?? ''}${user && process ? ' · ' : ''}${process ?? ''}${event.actor_pid != null ? `[${event.actor_pid}]` : ''}`}>
      {user ? (
        <span className="shrink-0 text-ink">
          <HighlightedText text={user} keyword={keyword} />
        </span>
      ) : null}
      {user && process ? <span className="shrink-0 text-ink-faint">·</span> : null}
      {process ? (
        <span className="flex min-w-0 items-center text-ink-muted">
          <span className="mono min-w-0 truncate">
            <HighlightedText text={process} keyword={keyword} />
          </span>
          {event.actor_pid != null ? (
            <span className="mono shrink-0 text-ink-faint">[{event.actor_pid}]</span>
          ) : null}
        </span>
      ) : null}
    </span>
  );
}

export function EventDetail({ event, keyword }: { event: NormalizedEvent; keyword: string }) {
  const metadata = useMemo(() => orderMetadata(event.metadata), [event.metadata]);
  const fields: { label: string; value: string }[] = [
    { label: 'event_id', value: event.event_id },
    { label: 'batch_id', value: event.batch_id },
    { label: 'source_ip', value: event.source_ip ?? '—' },
    { label: 'resource_type', value: event.resource_type },
    { label: 'severity_hint', value: event.severity_hint },
  ];

  return (
    <div className="border-t border-line/60 bg-surface-sunken/40 px-4 py-3">
      <dl className="grid grid-cols-1 gap-x-5 gap-y-2 pb-3 sm:grid-cols-2 lg:grid-cols-5">
        {fields.map((field) => (
          <div key={field.label} className="min-w-0">
            <dt className="mono text-[11px] uppercase tracking-[0.06em] text-ink-faint">
              {field.label}
            </dt>
            <dd className="mono mt-0.5 truncate text-[11px] text-ink-muted" title={field.value}>
              {field.value}
            </dd>
          </div>
        ))}
      </dl>

      <div className="grid gap-4 border-t border-line/60 pt-3 xl:grid-cols-12">
        <div className="min-w-0 xl:col-span-7">
          <div className="mb-1.5 flex items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-1.5">
              <span className="text-[11px] font-medium text-ink-faint">原始日志</span>
              <span className="chip">L{event.line_number}</span>
              <span className="chip">{event.platform}</span>
            </div>
            <CopyButton text={event.raw_log} label="复制原始日志" />
          </div>
          <pre className="code-block text-ink">
            <HighlightedText text={event.raw_log} keyword={keyword} />
          </pre>
        </div>

        <div className="min-w-0 xl:col-span-5">
          <div className="mb-1.5 flex items-center justify-between gap-2">
            <span className="text-[11px] font-medium text-ink-faint">扩展元数据</span>
            <span className="mono text-[11px] text-ink-faint">{metadata.length} 项</span>
          </div>
          {metadata.length === 0 ? (
            <p className="rounded-md border border-dashed border-line px-3 py-4 text-center text-[11px] text-ink-faint">
              该事件无扩展 metadata 字段
            </p>
          ) : (
            <dl className="divide-y divide-line/60 rounded-md border border-line bg-canvas/60">
              {metadata.map(([key, value]) => {
                const formatted = formatMetadataValue(value);
                return (
                  <div key={key} className="flex items-start gap-3 px-3 py-1.5">
                    <dt className="mono w-28 shrink-0 truncate text-[11px] text-ink-faint" title={key}>
                      {key}
                    </dt>
                    <dd
                      className={cx('mono min-w-0 flex-1 break-words text-[11px]', formatted.tone)}
                      title={formatted.text}
                    >
                      {formatted.text}
                    </dd>
                  </div>
                );
              })}
            </dl>
          )}
        </div>
      </div>
    </div>
  );
}
