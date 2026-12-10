export type HighlightKind = 'ip' | 'path' | 'command' | 'actor';

export const HIGHLIGHT_STYLES: Record<HighlightKind, { label: string; mark: string; dot: string }> = {
  ip: {
    label: '攻击源 IP',
    mark: 'bg-security-critical/25 text-fg-critical ring-1 ring-inset ring-security-critical/40',
    dot: 'bg-security-critical',
  },
  path: {
    label: '敏感文件路径',
    mark: 'bg-privacy-sensitive/25 text-fg-sensitive ring-1 ring-inset ring-privacy-sensitive/40',
    dot: 'bg-privacy-sensitive',
  },
  command: {
    label: '命令 / 进程',
    mark: 'bg-security-high/25 text-fg-high ring-1 ring-inset ring-security-high/40',
    dot: 'bg-security-high',
  },
  actor: {
    label: '账号 / 主体',
    mark: 'bg-info/20 text-fg-info ring-1 ring-inset ring-info/35',
    dot: 'bg-info',
  },
};

export const HIGHLIGHT_LEGEND: HighlightKind[] = ['ip', 'path', 'command', 'actor'];

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const IPV6 = /^[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,}$/i;
const COMMAND_NAMES =
  /^(sudo|su|doas|bash|sh|zsh|ksh|dash|login|sshd|sshd-session|ssh|scp|sftp|curl|wget|nc|ncat|netcat|python[\d.]*|perl|ruby|node|java|php|cron|crond|atd|systemd|systemctl|service|chmod|chown|chattr|dd|tar|zip|unzip|base64|openssl|cat|less|more|head|tail|cp|mv|rm|kill|pkg|apt|apt-get|yum|dnf|media-syncd)$/i;
const COMMAND_INLINE =
  /(?:^|[^\w.-])(sudo|su|sshd|bash|sh|python[\d.]*|perl|curl|wget|scp|nc|chmod|chown|cat|dd|tar|base64|openssl)(?:$|[^\w.-])/i;

export function classifyHighlight(value: string): HighlightKind {
  if (IPV4.test(value) || IPV6.test(value)) return 'ip';
  if (!/\s/.test(value) && (value.startsWith('/') || value.includes('/'))) return 'path';
  if (COMMAND_NAMES.test(value) || COMMAND_INLINE.test(value) || /\s/.test(value)) return 'command';
  return 'actor';
}

export function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export interface HighlightSegment {
  text: string;
  kind: HighlightKind | null;
}

/**
 * 把 `rawLog` 按 `highlights` 切成「普通文本 / 高亮片段」序列（不区分大小写、最长串优先、不重叠）。
 */
export function splitHighlights(rawLog: string, highlights: string[]): HighlightSegment[] {
  const source = typeof rawLog === 'string' ? rawLog : '';
  if (!source) return [];

  const tokens = Array.from(
    new Set(
      (Array.isArray(highlights) ? highlights : [])
        .map((item) => (typeof item === 'string' ? item.trim() : ''))
        .filter((item) => item.length >= 2),
    ),
  ).sort((a, b) => b.length - a.length);

  if (tokens.length === 0) return [{ text: source, kind: null }];

  const kindMap = new Map(tokens.map((t) => [t.toLowerCase(), classifyHighlight(t)]));
  const combined = new RegExp(`(${tokens.map(escapeRegExp).join('|')})`, 'gi');

  const segments: HighlightSegment[] = [];
  let cursor = 0;
  let match: RegExpExecArray | null = combined.exec(source);

  while (match !== null) {
    if (match.index > cursor) {
      segments.push({ text: source.slice(cursor, match.index), kind: null });
    }
    const text = match[0];
    if (text.length === 0) {
      combined.lastIndex += 1;
      match = combined.exec(source);
      continue;
    }
    segments.push({
      text,
      kind: kindMap.get(text.toLowerCase()) ?? classifyHighlight(text),
    });
    cursor = match.index + text.length;
    match = combined.exec(source);
  }

  if (cursor < source.length) {
    segments.push({ text: source.slice(cursor), kind: null });
  }
  return segments;
}
