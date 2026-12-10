import { ApiRequestError } from '../api/client';

/* ------------------------------------------------------------------ */
/* 样式类拼接                                                           */
/* ------------------------------------------------------------------ */

export type ClassValue = string | false | null | undefined;

export function cx(...parts: ClassValue[]): string {
  return parts.filter((part): part is string => typeof part === 'string' && part.length > 0).join(' ');
}

/* ------------------------------------------------------------------ */
/* 数值与文件大小                                                       */
/* ------------------------------------------------------------------ */

export function formatCount(value: number): string {
  return Number.isFinite(value) ? Math.round(value).toLocaleString('en-US') : '0';
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  return `${(kb / 1024).toFixed(2)} MB`;
}

/* ------------------------------------------------------------------ */
/* 统一 UTC 时间解析与格式化（消除本地/UTC 时区偏差）                     */
/* ------------------------------------------------------------------ */

const ISO_OFFSET = /(?:Z|[+-]\d{2}:?\d{2})$/i;

function pad2(value: number): string {
  return String(value).padStart(2, '0');
}

/** 解析后端 ISO-8601 字符串：缺省时区后缀时补 `Z`，统一按 UTC 解析。 */
export function parseUtc(raw: string): Date | null {
  const text = typeof raw === 'string' ? raw.trim() : '';
  if (!text) return null;
  const date = new Date(ISO_OFFSET.test(text) ? text : `${text}Z`);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function formatUtcParts(iso: string): { date: string; time: string } {
  const parsed = parseUtc(iso);
  if (!parsed) return { date: '--', time: typeof iso === 'string' ? iso : '' };
  return {
    date: `${parsed.getUTCFullYear()}-${pad2(parsed.getUTCMonth() + 1)}-${pad2(parsed.getUTCDate())}`,
    time: `${pad2(parsed.getUTCHours())}:${pad2(parsed.getUTCMinutes())}:${pad2(parsed.getUTCSeconds())}`,
  };
}

/** `2026-12-01 02:14:03` */
export function formatUtcFull(iso: string): string {
  const parsed = parseUtc(iso);
  if (!parsed) return iso;
  const { date, time } = formatUtcParts(iso);
  return `${date} ${time}`;
}

/** `12-01 02:14:03` */
export function formatUtcCompact(iso: string): string {
  const parsed = parseUtc(iso);
  if (!parsed) return iso;
  return `${pad2(parsed.getUTCMonth() + 1)}-${pad2(parsed.getUTCDate())} ${pad2(parsed.getUTCHours())}:${pad2(
    parsed.getUTCMinutes(),
  )}:${pad2(parsed.getUTCSeconds())}`;
}

/** `02:14:03` */
export function formatUtcClock(iso: string): string {
  const parsed = parseUtc(iso);
  if (!parsed) return iso;
  return `${pad2(parsed.getUTCHours())}:${pad2(parsed.getUTCMinutes())}:${pad2(parsed.getUTCSeconds())}`;
}

export function formatClockMs(epochMs: number): string {
  const date = new Date(epochMs);
  return `${pad2(date.getUTCHours())}:${pad2(date.getUTCMinutes())}:${pad2(date.getUTCSeconds())} UTC`;
}

export function formatDuration(startIso: string, endIso: string): string {
  const start = parseUtc(startIso);
  const end = parseUtc(endIso);
  if (!start || !end) return '—';
  const seconds = Math.max(0, Math.round((end.getTime() - start.getTime()) / 1000));
  return formatSecondsText(seconds);
}

export function formatSecondsText(totalSeconds: number): string {
  const seconds = Math.max(0, Math.round(totalSeconds));
  if (seconds < 60) return `${seconds} 秒`;
  const minutes = Math.floor(seconds / 60);
  const remSec = seconds % 60;
  if (minutes < 60) return remSec ? `${minutes} 分 ${remSec} 秒` : `${minutes} 分钟`;
  const hours = Math.floor(minutes / 60);
  const remMin = minutes % 60;
  return remMin ? `${hours} 小时 ${remMin} 分` : `${hours} 小时`;
}

/* ------------------------------------------------------------------ */
/* 字符串、HTML 转义、错误与剪贴板                                       */
/* ------------------------------------------------------------------ */

const HTML_ESCAPES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

export function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/g, (char) => HTML_ESCAPES[char] ?? char);
}

export function truncateText(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, Math.max(1, max - 1))}…` : text;
}

export function truncateMiddle(text: string, max: number): string {
  if (text.length <= max) return text;
  const head = Math.ceil((max - 1) * 0.42);
  const tail = max - 1 - head;
  return `${text.slice(0, head)}…${text.slice(text.length - tail)}`;
}

export function describeError(cause: unknown, fallback = '请求失败，请确认后端服务已启动'): string {
  if (cause instanceof ApiRequestError) return cause.detail;
  if (cause instanceof Error && cause.message) return cause.message;
  return fallback;
}

export async function copyToClipboard(text: string): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // 回落到 execCommand
    }
  }
  if (typeof document === 'undefined') return false;
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  textarea.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  }
  document.body.removeChild(textarea);
  return ok;
}
