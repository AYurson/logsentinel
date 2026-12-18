import type { ReactNode } from 'react';
import { cx } from '../../lib/format';

/* ------------------------------------------------------------------ */
/* 零依赖 Markdown 渲染                                                 */
/* ------------------------------------------------------------------ */

/*
 * 只覆盖研判报告实际会用到的语法：## / ### 标题、有序与无序列表（含缩进嵌套）、
 * **粗体**、*斜体*、`行内代码`、> 引用、水平分割线、GFM 管道表格与 ``` 代码块。
 * 不引入任何 Markdown 库，也不使用 dangerouslySetInnerHTML：
 * 所有文本都经由 React 文本节点输出，后端返回的 Markdown 无法注入标签。
 */

/* ------------------------------------------------------------------ */
/* 块级解析                                                             */
/* ------------------------------------------------------------------ */

interface ListItem {
  depth: number;
  ordered: boolean;
  text: string;
  children: ListItem[];
}

type Block =
  | { kind: 'heading'; level: number; text: string }
  | { kind: 'paragraph'; text: string }
  | { kind: 'quote'; lines: string[] }
  | { kind: 'list'; items: ListItem[] }
  | { kind: 'table'; headers: string[]; rows: string[][] }
  | { kind: 'code'; lines: string[] }
  | { kind: 'rule' };

const HEADING = /^(#{1,6})\s+(.*)$/;
const RULE = /^([-*_])(?:\s*[-*_]){2,}$/;
const UNORDERED = /^(\s*)[-*+]\s+(.*)$/;
const ORDERED = /^(\s*)(\d+)[.)]\s+(.*)$/;
const QUOTE = /^\s*>\s?(.*)$/;
const FENCE = /^\s*```\s*(\w*)\s*$/;
const TABLE_SEP = /^\s*\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$/;

function splitTableRow(line: string): string[] {
  const trimmed = line.trim().replace(/^\|/, '').replace(/\|$/, '');
  return trimmed.split('|').map((cell) => cell.trim());
}

function isTableStart(lines: string[], index: number): boolean {
  if (index + 1 >= lines.length) return false;
  const header = lines[index];
  const sep = lines[index + 1];
  return header.includes('|') && TABLE_SEP.test(sep);
}

const CJK = /[\u2E80-\u9FFF\uF900-\uFAFF\u3000-\u303F\uFF00-\uFFEF]/;

/** 合并被换行拆开的段落：中文之间不补空格，避免出现「字 字」夹缝 */
function joinLines(lines: string[]): string {
  let out = '';
  for (const line of lines) {
    if (!out) {
      out = line;
      continue;
    }
    const prev = out[out.length - 1] ?? '';
    const next = line[0] ?? '';
    out += CJK.test(prev) && CJK.test(next) ? line : ` ${line}`;
  }
  return out;
}

function insertItem(items: ListItem[], item: ListItem): void {
  if (item.depth === 0 || items.length === 0) {
    items.push(item);
    return;
  }
  let target = items[items.length - 1];
  for (let level = 1; level < item.depth; level += 1) {
    const next = target.children[target.children.length - 1];
    if (!next) break;
    target = next;
  }
  target.children.push(item);
}

function appendToLastItem(items: ListItem[], text: string): void {
  let target = items[items.length - 1];
  while (target.children.length > 0) target = target.children[target.children.length - 1];
  target.text = `${target.text} ${text}`.trim();
}

function isListLine(line: string): boolean {
  return UNORDERED.test(line) || ORDERED.test(line);
}

function parseBlocks(markdown: string): Block[] {
  const lines = markdown.replace(/\r\n?/g, '\n').split('\n');
  const blocks: Block[] = [];
  let index = 0;

  while (index < lines.length) {
    const line = lines[index];

    if (!line.trim()) {
      index += 1;
      continue;
    }

    if (FENCE.test(line)) {
      const body: string[] = [];
      index += 1;
      while (index < lines.length && !FENCE.test(lines[index])) {
        body.push(lines[index]);
        index += 1;
      }
      index += 1; // 跳过闭合围栏
      blocks.push({ kind: 'code', lines: body });
      continue;
    }

    const heading = HEADING.exec(line);
    if (heading) {
      blocks.push({ kind: 'heading', level: heading[1].length, text: heading[2].trim() });
      index += 1;
      continue;
    }

    if (RULE.test(line.trim())) {
      blocks.push({ kind: 'rule' });
      index += 1;
      continue;
    }

    if (QUOTE.test(line)) {
      const quoteLines: string[] = [];
      while (index < lines.length) {
        const matched = QUOTE.exec(lines[index]);
        if (!matched) break;
        quoteLines.push(matched[1]);
        index += 1;
      }
      blocks.push({ kind: 'quote', lines: quoteLines });
      continue;
    }

    if (isTableStart(lines, index)) {
      const headers = splitTableRow(lines[index]);
      index += 2; // 跳过表头与分隔行
      const rows: string[][] = [];
      while (index < lines.length) {
        const rowLine = lines[index];
        if (!rowLine.trim() || !rowLine.includes('|')) break;
        if (HEADING.test(rowLine) || FENCE.test(rowLine) || QUOTE.test(rowLine)) break;
        rows.push(splitTableRow(rowLine));
        index += 1;
      }
      blocks.push({ kind: 'table', headers, rows });
      continue;
    }

    if (isListLine(line)) {
      const items: ListItem[] = [];
      while (index < lines.length) {
        const current = lines[index];
        const unordered = UNORDERED.exec(current);
        const ordered = unordered ? null : ORDERED.exec(current);
        if (!unordered && !ordered) {
          // 缩进续行并入上一项，避免被当成新段落
          if (items.length > 0 && /^\s{2,}\S/.test(current)) {
            appendToLastItem(items, current.trim());
            index += 1;
            continue;
          }
          break;
        }
        const indent = unordered ? unordered[1].length : (ordered?.[1].length ?? 0);
        const text = unordered ? unordered[2].trim() : (ordered?.[3].trim() ?? '');
        insertItem(items, {
          depth: Math.floor(indent / 2),
          ordered: !unordered,
          text,
          children: [],
        });
        index += 1;
      }
      blocks.push({ kind: 'list', items });
      continue;
    }

    const paragraph: string[] = [];
    while (index < lines.length) {
      const current = lines[index];
      if (
        !current.trim() ||
        HEADING.test(current) ||
        RULE.test(current.trim()) ||
        QUOTE.test(current) ||
        FENCE.test(current) ||
        isTableStart(lines, index) ||
        isListLine(current)
      ) {
        break;
      }
      paragraph.push(current.trim());
      index += 1;
    }
    blocks.push({ kind: 'paragraph', text: joinLines(paragraph) });
  }

  return blocks;
}

/* ------------------------------------------------------------------ */
/* 行内渲染                                                             */
/* ------------------------------------------------------------------ */

const INLINE_CODE_CLASS =
  'rounded border border-line bg-surface-sunken px-1 py-[1px] font-mono text-[11px] text-ink';

/**
 * 行内语法：`code` / **bold** / *italic* / [label](https://…)。
 * 只放行 http(s) 链接；正则按调用逐次创建，递归渲染不会互相污染 lastIndex。
 */
function renderInline(text: string, keyPrefix: string): ReactNode[] {
  const pattern = /(`[^`\n]+`)|(\*\*[^*\n]+\*\*)|(\*[^*\n]+\*)|(\[[^\]\n]+\]\((https?:\/\/[^\s)]+)\))/g;
  const nodes: ReactNode[] = [];
  let cursor = 0;
  let matched: RegExpExecArray | null = pattern.exec(text);

  while (matched !== null) {
    if (matched.index > cursor) nodes.push(text.slice(cursor, matched.index));
    const token = matched[0];
    const key = `${keyPrefix}-${matched.index}`;

    if (token.startsWith('`')) {
      nodes.push(
        <code key={key} className={INLINE_CODE_CLASS}>
          {token.slice(1, -1)}
        </code>,
      );
    } else if (token.startsWith('**')) {
      nodes.push(
        <strong key={key} className="font-semibold text-ink">
          {renderInline(token.slice(2, -2), key)}
        </strong>,
      );
    } else if (token.startsWith('*')) {
      nodes.push(
        <em key={key} className="italic text-ink/90">
          {renderInline(token.slice(1, -1), key)}
        </em>,
      );
    } else {
      const link = /^\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)$/.exec(token);
      if (link) {
        nodes.push(
          <a
            key={key}
            href={link[2]}
            target="_blank"
            rel="noreferrer noopener"
            className="text-info underline decoration-info/40 underline-offset-2 transition-colors hover:decoration-info"
          >
            {renderInline(link[1], key)}
          </a>,
        );
      } else {
        nodes.push(token);
      }
    }

    cursor = matched.index + token.length;
    matched = pattern.exec(text);
  }

  if (cursor < text.length) nodes.push(text.slice(cursor));
  return nodes;
}

/* ------------------------------------------------------------------ */
/* 块级渲染                                                             */
/* ------------------------------------------------------------------ */

function HeadingView({ level, text, prefix }: { level: number; text: string; prefix: string }) {
  if (level <= 1) {
    return (
      <h2 className="mt-4 text-[15px] font-semibold tracking-tight text-ink first:mt-0">
        {renderInline(text, prefix)}
      </h2>
    );
  }
  if (level === 2) {
    // 研判报告的四段结构标题：细分割线 + 加粗，克制地建立段落层级
    return (
      <h3 className="mt-5 border-b border-line pb-1.5 text-[13px] font-semibold tracking-tight text-ink first:mt-0">
        {renderInline(text, prefix)}
      </h3>
    );
  }
  if (level === 3) {
    return (
      <h4 className="mt-4 text-[12px] font-medium text-ink first:mt-0">
        {renderInline(text, prefix)}
      </h4>
    );
  }
  return <p className="eyebrow mt-3 first:mt-0">{renderInline(text, prefix)}</p>;
}

function ListView({ items, prefix }: { items: ListItem[]; prefix: string }) {
  const ordered = items.every((item) => item.ordered);
  const ListTag = ordered ? 'ol' : 'ul';
  return (
    <ListTag
      className={cx(
        'mt-2 space-y-1 pl-4 first:mt-0 marker:text-ink-faint',
        ordered ? 'list-decimal' : 'list-disc',
      )}
    >
      {items.map((item, index) => (
        <li key={`${prefix}-${index}`} className="text-[13px] leading-[1.7] text-ink/85">
          {renderInline(item.text, `${prefix}-${index}`)}
          {item.children.length > 0 ? (
            <ListView items={item.children} prefix={`${prefix}-${index}-sub`} />
          ) : null}
        </li>
      ))}
    </ListTag>
  );
}

function renderBlock(block: Block, index: number): ReactNode {
  const key = `md-${index}`;

  switch (block.kind) {
    case 'heading':
      return <HeadingView key={key} level={block.level} text={block.text} prefix={key} />;
    case 'paragraph':
      return (
        <p key={key} className="mt-2 text-[13px] leading-[1.75] text-ink/85 first:mt-0">
          {renderInline(block.text, key)}
        </p>
      );
    case 'quote':
      return (
        <blockquote
          key={key}
          className="mt-2 border-l-2 dark:border-l border-line-strong bg-surface-sunken/70 px-3 py-2 text-[12px] leading-relaxed text-ink-muted first:mt-0"
        >
          {block.lines.map((line, lineIndex) => (
            <p key={`${key}-${lineIndex}`} className="mt-1 first:mt-0">
              {renderInline(line, `${key}-${lineIndex}`)}
            </p>
          ))}
        </blockquote>
      );
    case 'list':
      return <ListView key={key} items={block.items} prefix={key} />;
    case 'table':
      return (
        <div
          key={key}
          className="mt-2.5 overflow-x-auto rounded-md border border-line bg-canvas/40 first:mt-0"
        >
          <table className="w-full border-collapse text-left text-[12px]">
            <thead>
              <tr className="border-b border-line bg-canvas/80">
                {block.headers.map((header, colIndex) => (
                  <th
                    key={`${key}-h-${colIndex}`}
                    className="whitespace-nowrap px-3 py-2 text-[11px] font-medium text-ink-faint"
                  >
                    {renderInline(header, `${key}-h-${colIndex}`)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-line/70">
              {block.rows.map((row, rowIndex) => (
                <tr
                  key={`${key}-r-${rowIndex}`}
                  className="transition-colors hover:bg-surface-raised/40 dark:hover:bg-white/[.06]"
                >
                  {block.headers.map((_, colIndex) => {
                    const cellText = row[colIndex] ?? '';
                    const isIsoTimestamp = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2})?/.test(cellText.trim());
                    return (
                      <td
                        key={`${key}-r-${rowIndex}-c-${colIndex}`}
                        className={cx(
                          'px-3 py-2 align-top text-[12px] leading-relaxed text-ink/90',
                          colIndex === 0 && 'whitespace-nowrap font-medium text-ink',
                          isIsoTimestamp && 'mono whitespace-nowrap text-[11px] text-ink-muted',
                        )}
                      >
                        {renderInline(cellText, `${key}-r-${rowIndex}-c-${colIndex}`)}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    case 'code':
      return (
        <pre key={key} className="code-block mt-2 first:mt-0">
          <code>{block.lines.join('\n')}</code>
        </pre>
      );
    case 'rule':
      return <div key={key} role="separator" className="my-3 h-px bg-line" />;
    default:
      return null;
  }
}

/* ------------------------------------------------------------------ */
/* 组件                                                                 */
/* ------------------------------------------------------------------ */

export interface MarkdownPanelProps {
  /** AI 或模板降级产出的四段结构化 Markdown（定性定级 / 链路复盘 / 影响评估 / 处置建议） */
  markdown: string;
  className?: string;
}

export function MarkdownPanel({ markdown, className }: MarkdownPanelProps) {
  const source = typeof markdown === 'string' ? markdown : '';

  if (!source.trim()) {
    return <p className={cx('text-[12px] text-ink-faint', className)}>暂无研判内容</p>;
  }

  const blocks = parseBlocks(source);

  return (
    <div className={cx('text-[13px] leading-[1.75] text-ink/85', className)}>
      {blocks.map((block, index) => renderBlock(block, index))}
    </div>
  );
}
