import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import test from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { checkPushDuplicate, checkUploadDuplicate, clearAllBatches, getMcpConfig, pushLogs, rotateMcpToken, testMcpConnection, updateMcpConfig, uploadLogs } from '../src/api/client';
import { DuplicateLogModal } from '../src/components/ui/DuplicateLogModal';
import { AgentRemediationPanel } from '../src/pages/incidents/AgentRemediationPanel';
import { buildClaudeCodeCommand, buildCodexConfigToml, buildStdioJson, buildStreamableHttpJson } from '../src/lib/mcpSnippets';
import { RouteErrorBoundary } from '../src/App';
import { RiskDomainBadge, SeverityBadge } from '../src/components/soc/Badges';
import { computeLayeredPositions } from '../src/components/soc/graphLayout';
import { MarkdownPanel } from '../src/components/soc/MarkdownPanel';
import { EmptyState } from '../src/components/ui/EmptyState';
import { Segmented } from '../src/components/ui/Segmented';
import { AnalysisPanel } from '../src/pages/incidents/AnalysisPanel';
import { parseLlmTimeoutInput } from '../src/components/LlmConfigModal';
import { mergeSelectedFiles } from '../src/pages/IngestPage';
import { BATCH_MODE_LABELS, BATCH_STATUS_META } from '../src/lib/batch';
import { classifyHighlight, splitHighlights } from '../src/lib/evidence';
import { filenameFromDisposition } from '../src/lib/export';
import {
  escapeHtml,
  formatBytes,
  formatCount,
  formatDuration,
  formatSecondsText,
  formatUtcCompact,
  formatUtcFull,
  parseUtc,
  truncateMiddle,
} from '../src/lib/format';
import {
  buildResourceOption,
  buildSourceOption,
  buildTimelineOption,
  toTimelineRows,
} from '../src/pages/dashboard/chartOptions';
import {
  CHART_COLORS,
  chartTooltipRow,
  getChartColors,
  getGraphCategoryVisuals,
  getRiskDomainChartColors,
  getSourceColors,
  sourceColorOf,
  withAlpha,
} from '../src/theme/chart';

test('parseUtc treats naive ISO timestamps consistently as UTC', () => {
  const withZ = parseUtc('2026-12-01T02:14:03Z');
  const naive = parseUtc('2026-12-01T02:14:03');
  assert.ok(withZ && naive);
  assert.equal(naive.getTime(), withZ.getTime());
  assert.equal(formatUtcFull('2026-12-01T02:14:03'), '2026-12-01 02:14:03');
  assert.equal(formatUtcCompact('2026-12-01T02:14:03Z'), '12-01 02:14:03');
  assert.equal(parseUtc('not-a-date'), null);
  assert.equal(formatUtcFull('not-a-date'), 'not-a-date');
});

test('format helpers handle counts, bytes, duration, seconds, truncation and HTML escaping', () => {
  assert.equal(formatCount(12345), '12,345');
  assert.equal(formatCount(Number.NaN), '0');
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(2048), '2.0 KB');
  assert.equal(formatDuration('bad', '2026-12-01T02:14:43Z'), '—');
  assert.equal(formatDuration('2026-12-01T02:14:03Z', '2026-12-01T02:14:43Z'), '40 秒');
  assert.equal(formatDuration('2026-12-01T02:14:03Z', '2026-12-01T02:17:31Z'), '3 分 28 秒');
  assert.equal(formatDuration('2026-12-01T02:00:00Z', '2026-12-01T04:05:00Z'), '2 小时 5 分');
  assert.equal(formatSecondsText(45), '45 秒');
  assert.equal(formatSecondsText(125), '2 分 5 秒');
  assert.equal(
    truncateMiddle('/home/alice/Documents/very_long_secret_file_2026.txt', 24),
    '/home/alic…file_2026.txt',
  );
  assert.equal(
    escapeHtml('<script>"x"&\'y\'</script>'),
    '&lt;script&gt;&quot;x&quot;&amp;&#39;y&#39;&lt;/script&gt;',
  );
});

test('classifyHighlight and splitHighlights distinguish commands, paths, IPs and actors without overlap', () => {
  assert.equal(classifyHighlight('185.220.101.45'), 'ip');
  assert.equal(classifyHighlight('/etc/shadow'), 'path');
  assert.equal(classifyHighlight('/usr/bin/cat /etc/shadow'), 'command');
  assert.equal(classifyHighlight('alice'), 'actor');

  const segments = splitHighlights('alice ran /usr/bin/cat /etc/shadow from 185.220.101.45', [
    'cat',
    '/usr/bin/cat /etc/shadow',
    'alice',
    '185.220.101.45',
  ]);
  const highlighted = segments.filter((s) => s.kind !== null);
  assert.equal(highlighted.length, 3);
  assert.deepEqual(
    highlighted.map((s) => [s.text, s.kind]),
    [
      ['alice', 'actor'],
      ['/usr/bin/cat /etc/shadow', 'command'],
      ['185.220.101.45', 'ip'],
    ],
  );
});

test('toTimelineRows preserves contiguous streams and anchors multi-day idle gaps to zero', () => {
  assert.deepEqual(toTimelineRows([]), []);

  const single = toTimelineRows([{ timestamp: '2026-12-01T02:14:00Z', security: 4, privacy: 2 }]);
  assert.equal(single.length, 3);
  assert.equal(single[0]?.security, 0);
  assert.equal(single[1]?.security, 4);
  assert.equal(single[2]?.security, 0);

  const contiguous = toTimelineRows([
    { timestamp: '2026-12-01T02:00:00Z', security: 2, privacy: 1 },
    { timestamp: '2026-12-01T02:05:00Z', security: 5, privacy: 3 },
  ]);
  assert.equal(contiguous.length, 2);

  const crossDay = toTimelineRows([
    { timestamp: '2026-12-01T02:14:00Z', security: 3, privacy: 3 },
    { timestamp: '2026-12-02T02:30:00Z', security: 1, privacy: 7 },
  ]);
  assert.ok(crossDay.length >= 5);
  assert.equal(crossDay[0]?.security, 0);
  assert.equal(crossDay[0]?.privacy, 0);
  const zeroMid = crossDay.slice(1, -1).filter((r) => r.security === 0 && r.privacy === 0);
  assert.ok(zeroMid.length >= 2);
  assert.equal(crossDay[crossDay.length - 1]?.security, 0);
  assert.equal(crossDay[crossDay.length - 1]?.privacy, 0);
});

test('computeLayeredPositions dynamically expands vertical spacing and handles compact node graphs', () => {
  assert.equal(computeLayeredPositions([]).size, 0);

  const twoCols = computeLayeredPositions([
    { id: 'ip:1', name: '1.1.1.1', category: 'ip', value: 1, risk_domain: 'security', event_ids: [] },
    { id: 'file:1', name: '/etc/shadow', category: 'file', value: 1, risk_domain: 'privacy', event_ids: [] },
  ]);
  assert.ok(twoCols.get('ip:1')!.x < twoCols.get('file:1')!.x);

  const crowdedNodes = [
    { id: 'ip:1', name: '185.220.101.45', category: 'ip' as const, value: 5, risk_domain: 'security' as const, event_ids: [] },
    { id: 'user:alice', name: 'alice', category: 'user' as const, value: 4, risk_domain: 'security' as const, event_ids: [] },
    { id: 'proc:py', name: 'python3', category: 'process' as const, value: 6, risk_domain: 'privacy' as const, event_ids: [] },
    { id: 'device:cam', name: '/dev/video0', category: 'device' as const, value: 1, risk_domain: 'privacy' as const, event_ids: [] },
    ...Array.from({ length: 6 }, (_, i) => ({
      id: `file:${i}`,
      name: `/home/alice/file_${i}.txt`,
      category: 'file' as const,
      value: 1,
      risk_domain: 'privacy' as const,
      event_ids: [],
    })),
  ];
  const positions = computeLayeredPositions(crowdedNodes);
  assert.equal(positions.size, crowdedNodes.length);
  const fileYs = Array.from({ length: 6 }, (_, i) => positions.get(`file:${i}`)!.y).sort((a, b) => a - b);
  for (let i = 1; i < fileYs.length; i += 1) {
    assert.ok(fileYs[i] - fileYs[i - 1] >= 70, `file gap too tight: ${fileYs[i] - fileYs[i - 1]}`);
  }
});

test('batch metadata mappings and report filename parsing stay consistent', () => {
  assert.equal(BATCH_MODE_LABELS.upload, '上传');
  assert.equal(BATCH_MODE_LABELS.replay, '回放');
  assert.equal(BATCH_MODE_LABELS.push, '推送');
  assert.equal(BATCH_STATUS_META.running.dot, 'bg-info');
  assert.equal(BATCH_STATUS_META.completed.dot, 'bg-baseline');
  assert.equal(BATCH_STATUS_META.failed.label, '失败');

  assert.equal(
    filenameFromDisposition("attachment; filename*=UTF-8''audit%20report%2001.html", {
      incident_id: 'inc_1',
      format: 'html',
    }),
    'audit report 01.html',
  );
  assert.equal(
    filenameFromDisposition('attachment; filename="logsentinel.md"', {
      batch_id: 'b_1',
      format: 'markdown',
    }),
    'logsentinel.md',
  );
  assert.equal(
    filenameFromDisposition(null, { batch_id: 'b_1', format: 'markdown' }),
    'logsentinel-audit.md',
  );
});


/** 解析 hex / rgba 颜色色相；灰阶返回 null，用于断言浅色色板无紫/洋红。 */
function hueOfCssColor(color: string): number | null {
  let rgb: [number, number, number] | null = null;
  if (color.startsWith('#')) {
    const clean = color.slice(1);
    if (clean.length === 6) {
      rgb = [
        Number.parseInt(clean.slice(0, 2), 16),
        Number.parseInt(clean.slice(2, 4), 16),
        Number.parseInt(clean.slice(4, 6), 16),
      ];
    }
  } else {
    const match = color.match(/rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/);
    if (match) {
      rgb = [Number(match[1]), Number(match[2]), Number(match[3])];
    }
  }
  if (!rgb) return null;
  const [r, g, b] = rgb;
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const delta = max - min;
  if (delta === 0) return null;
  let hue: number;
  if (max === r) hue = ((g - b) / delta) % 6;
  else if (max === g) hue = (b - r) / delta + 2;
  else hue = (r - g) / delta + 4;
  hue *= 60;
  return hue < 0 ? hue + 360 : hue;
}

test('chart theme helpers and ECharts option builders produce structured tooltips cleanly', () => {
  assert.equal(withAlpha('#F43F5E', 0.25), 'rgba(244, 63, 94, 0.25)');
  const rowHtml = chartTooltipRow('安全威胁', '4', CHART_COLORS.security);
  assert.ok(rowHtml.includes('安全威胁'));
  assert.ok(rowHtml.includes('tabular-nums'));

  assert.equal(buildTimelineOption([]), null);
  const timelineOpt = buildTimelineOption(
    toTimelineRows([
      { timestamp: '2026-12-01T02:14:00Z', security: 3, privacy: 1 },
      { timestamp: '2026-12-01T02:16:00Z', security: 2, privacy: 4 },
    ]),
  );
  assert.ok(timelineOpt && Array.isArray(timelineOpt.series) && timelineOpt.series.length === 2);

  assert.equal(buildSourceOption([], 0), null);
  const sourceOpt = buildSourceOption([{ source_type: 'auth', count: 280, ratio: 0.456 }], 614);
  assert.ok(sourceOpt && Array.isArray(sourceOpt.series) && sourceOpt.series.length === 1);

  assert.equal(buildResourceOption([]), null);
  const resOpt = buildResourceOption([
    { resource_target: '/etc/shadow', resource_type: 'file', risk_domain: 'privacy', count: 3 },
  ]);
  assert.ok(resOpt && Array.isArray(resOpt.series) && resOpt.series.length === 1);
});

test('dark chart and CSS colors avoid purple and magenta and produce valid glass tooltips', () => {
  const css = readFileSync(resolve(process.cwd(), 'src/index.css'), 'utf8');
  const tokens = parseCssThemeTokens(css, "html[data-theme='dark']");
  const palette = [
    ...Object.values(tokens).map((rgb) => `rgb(${rgb.join(',')})`),
    ...Object.values(CHART_COLORS),
    ...Object.values(getSourceColors('dark')),
    ...Object.values(getGraphCategoryVisuals('dark')).flatMap(({ stroke, fill }) => [stroke, fill]),
  ];
  for (const color of palette) {
    const hue = hueOfCssColor(color);
    assert.ok(hue === null || hue < 250 || hue > 340, color);
    assert.doesNotMatch(color, /NaN/);
  }
  assert.equal(withAlpha(CHART_COLORS.security, 0.25), 'rgba(255, 69, 58, 0.25)');
  assert.equal(withAlpha(CHART_COLORS.inkMuted, 0.08), 'rgba(175, 175, 177, 0.08)');
  const timeline = buildTimelineOption(toTimelineRows([
    { timestamp: '2026-12-01T02:14:00Z', security: 3, privacy: 1 },
  ])) as { tooltip: { extraCssText: string }; series: Array<{ lineStyle: { color: string } }> };
  assert.match(timeline.tooltip.extraCssText, /backdrop-filter:blur\(24px\)/);
  assert.deepEqual(timeline.series.map((series) => series.lineStyle.color), ['#ff453a', '#5ac8fa']);
  assert.doesNotMatch(JSON.stringify(timeline), /NaN/);
});

test('light theme palette is high-contrast, purple-free, and drives chart option colors', () => {
  const dark = getChartColors('dark');
  const light = getChartColors('light');
  assert.notDeepEqual(light, dark);
  assert.equal(light.surface, '#FFFFFF');
  assert.equal(light.ink, '#201f1e');
  assert.equal(light.lineStrong, '#d1d1d1');
  assert.equal(light.security, '#e81123');
  assert.equal(light.securityHigh, '#d97706');
  assert.equal(light.privacy, '#0078d4');
  assert.equal(light.neutral, '#107c41');

  const forbidden = ['#A855F7', '#EC4899', '#D8B4FE', '#C084FC', '#8B5CF6', '#F472B6'];
  const lightGraph = getGraphCategoryVisuals('light');
  const lightValues = [
    ...Object.values(light),
    ...Object.values(getSourceColors('light')),
    ...Object.values(getRiskDomainChartColors('light')),
    ...Object.values(lightGraph).flatMap((visual) => [visual.stroke, visual.fill]),
  ];
  for (const value of lightValues) {
    assert.ok(
      !forbidden.some((hex) => value.toUpperCase().includes(hex)),
      `浅色配色不得包含紫色/洋红：${value}`,
    );
    const hue = hueOfCssColor(value);
    if (hue !== null) {
      assert.ok(
        hue < 250 || hue > 340,
        `浅色配色色相 ${hue.toFixed(1)} 落在紫色/洋红区间：${value}`,
      );
    }
  }
  assert.notDeepEqual(lightGraph, getGraphCategoryVisuals('dark'));
  assert.equal(lightGraph.ip.stroke, light.security);
  assert.equal(sourceColorOf('auth'), '#579deb');
  assert.equal(sourceColorOf('auth', 'light'), '#0078d4');
  assert.ok(chartTooltipRow('安全威胁', '4', light.security, 'light').includes(light.ink));

  const timeline = buildTimelineOption(
    toTimelineRows([
      { timestamp: '2026-12-01T02:14:00Z', security: 3, privacy: 1 },
      { timestamp: '2026-12-01T02:16:00Z', security: 2, privacy: 4 },
    ]),
    'light',
  ) as {
    tooltip: { backgroundColor?: string; borderColor?: string; extraCssText?: string };
    series: Array<{
      lineStyle?: { color?: string };
      areaStyle?: { color?: string | { type?: string } };
    }>;
  };
  assert.equal(timeline.tooltip.backgroundColor, 'rgba(255,255,255,0.88)');
  assert.equal(timeline.tooltip.borderColor, '#d1d1d1');
  assert.ok(timeline.tooltip.extraCssText?.includes('box-shadow:0 8px 24px rgba(0,0,0,0.12)'));
  assert.equal(timeline.series[0]?.lineStyle?.color, light.security);
  assert.equal(timeline.series[1]?.lineStyle?.color, light.privacy);
  // 浅色面积填充为纯色墨洗（无渐变），深色仍保留原有纵向渐变。
  assert.equal(typeof timeline.series[0]?.areaStyle?.color, 'string');
  const darkTimeline = buildTimelineOption(
    toTimelineRows([
      { timestamp: '2026-12-01T02:14:00Z', security: 3, privacy: 1 },
      { timestamp: '2026-12-01T02:16:00Z', security: 2, privacy: 4 },
    ]),
  ) as { series: Array<{ areaStyle?: { color?: string | { type?: string } } }> };
  assert.equal(typeof darkTimeline.series[0]?.areaStyle?.color, 'object');

  const resource = buildResourceOption(
    [{ resource_target: '/etc/shadow', resource_type: 'file', risk_domain: 'privacy', count: 3 }],
    'light',
  ) as {
    tooltip: { backgroundColor?: string; borderColor?: string };
    series: Array<{ data: Array<{ itemStyle: { color: string } }> }>;
  };
  assert.equal(resource.tooltip.backgroundColor, 'rgba(255,255,255,0.88)');
  assert.equal(resource.tooltip.borderColor, '#d1d1d1');
  assert.equal(
    resource.series[0]?.data[0]?.itemStyle.color,
    getRiskDomainChartColors('light').privacy,
  );

  const source = buildSourceOption(
    [{ source_type: 'auth', count: 280, ratio: 0.456 }],
    614,
    'light',
  ) as {
    tooltip: { backgroundColor?: string; borderColor?: string };
    series: Array<{ data: Array<{ itemStyle: { color: string } }> }>;
  };
  assert.equal(source.tooltip.backgroundColor, 'rgba(255,255,255,0.88)');
  assert.equal(source.tooltip.borderColor, '#d1d1d1');
  assert.equal(source.series[0]?.data[0]?.itemStyle.color, sourceColorOf('auth', 'light'));

  const defaultSource = buildSourceOption(
    [{ source_type: 'auth', count: 280, ratio: 0.456 }],
    614,
  ) as { tooltip: { backgroundColor?: string } };
  assert.equal(defaultSource.tooltip.backgroundColor, 'rgba(44,44,46,0.80)');
});

test('React UI components render accessible markup, GFM tables, and safe links', () => {
  const segHtml = renderToStaticMarkup(
    createElement(Segmented<'time' | 'line'>, {
      label: '排序',
      compactLabelOnMobile: true,
      value: 'time',
      loadingValue: 'line',
      onChange: () => {},
      options: [
        { value: 'time', label: '时间序' },
        { value: 'line', label: '行号序' },
      ],
    }),
  );
  assert.ok(segHtml.includes('role="group"'));
  assert.ok(segHtml.includes('aria-pressed="true"'));
  assert.ok(segHtml.includes('sr-only sm:not-sr-only'));
  assert.ok(segHtml.includes('animate-spin'));

  const emptyHtml = renderToStaticMarkup(
    createElement(EmptyState, { title: '暂无事件', description: '请先运行回放' }),
  );
  assert.ok(emptyHtml.includes('暂无事件'));
  assert.ok(emptyHtml.includes('请先运行回放'));

  const badgeHtml = renderToStaticMarkup(
    createElement(
      'div',
      null,
      createElement(SeverityBadge, { severity: 'critical' }),
      createElement(RiskDomainBadge, { riskDomain: 'privacy' }),
    ),
  );
  assert.ok(badgeHtml.includes('text-fg-critical'));
  assert.ok(badgeHtml.includes('text-fg-sensitive'));

  const mdHtml = renderToStaticMarkup(
    createElement(MarkdownPanel, {
      markdown: [
        '| 阶段 | 首次出现 | 链接 |',
        '| --- | --- | --- |',
        '| 初始访问 | 2026-12-01T02:14:03 | [bad](javascript:alert(1)) |',
      ].join('\n'),
    }),
  );
  assert.ok(mdHtml.includes('whitespace-nowrap font-medium text-ink'));
  assert.ok(mdHtml.includes('mono whitespace-nowrap text-[11px] text-ink-muted'));
  assert.ok(!mdHtml.includes('<a '), 'javascript: links must render as plain text, not anchors');

  const safeLinkHtml = renderToStaticMarkup(
    createElement(MarkdownPanel, { markdown: '[docs](https://logsentinel.local/runbook)' }),
  );
  assert.ok(safeLinkHtml.includes('href="https://logsentinel.local/runbook"'));
  assert.ok(safeLinkHtml.includes('rel="noreferrer noopener"'));

  const boundaryState = RouteErrorBoundary.getDerivedStateFromError(new Error('渲染故障模拟'));
  assert.equal(boundaryState.error?.message, '渲染故障模拟');
  const boundaryOkHtml = renderToStaticMarkup(
    createElement(RouteErrorBoundary, null, createElement('span', null, 'healthy')),
  );
  assert.ok(boundaryOkHtml.includes('healthy'));

  const timeoutDegradedHtml = renderToStaticMarkup(
    createElement(AnalysisPanel, {
      markdown: '## 1. 结论',
      source: 'template_fallback',
      model: null,
      degradedReason: 'AnalystError: 响应超时（read timeout=15s）',
      generatedAt: null,
      analyzing: false,
      error: null,
      onAnalyze: () => {},
      onOpenLlmConfig: () => {},
    }),
  );
  assert.ok(timeoutDegradedHtml.includes('调整超时配置'));

  const offlineDegradedHtml = renderToStaticMarkup(
    createElement(AnalysisPanel, {
      markdown: '## 1. 结论',
      source: 'template_fallback',
      model: null,
      degradedReason: '未配置 LLM 凭据，使用离线模板研判',
      generatedAt: null,
      analyzing: false,
      error: null,
      onAnalyze: () => {},
      onOpenLlmConfig: () => {},
    }),
  );
  assert.ok(!offlineDegradedHtml.includes('调整超时配置'));

  assert.equal(parseLlmTimeoutInput(''), 90);
  assert.equal(parseLlmTimeoutInput('   '), 90);
  assert.equal(parseLlmTimeoutInput('abc'), 90);
  assert.equal(parseLlmTimeoutInput('1'), 3);
  assert.equal(parseLlmTimeoutInput('999'), 300);
  assert.equal(parseLlmTimeoutInput('120'), 120);

  const f1 = new File(['line1\n'], 'Linux_2k.log', { type: 'text/plain' });
  const f2 = new File(['line2\n'], 'Android_2k.log', { type: 'text/plain' });
  const f1Dup = new File(['line1\n'], 'Linux_2k.log', { type: 'text/plain' });
  const merged = mergeSelectedFiles([f1], [f1Dup, f2]);
  assert.deepEqual(
    merged.map((f) => f.name),
    ['Linux_2k.log', 'Android_2k.log'],
  );
});

type Rgb = [number, number, number];

function rgbToLab([r, g, b]: Rgb): [number, number, number] {
  const lin = [r, g, b].map((c) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  const x = (lin[0] * 0.4124 + lin[1] * 0.3576 + lin[2] * 0.1805) / 0.95047;
  const y = (lin[0] * 0.2126 + lin[1] * 0.7152 + lin[2] * 0.0722) / 1.0;
  const z = (lin[0] * 0.0193 + lin[1] * 0.1192 + lin[2] * 0.9505) / 1.08883;
  const f = (t: number) => (t > 0.008856 ? Math.cbrt(t) : 7.787 * t + 16 / 116);
  const fx = f(x);
  const fy = f(y);
  const fz = f(z);
  return [116 * fy - 16, 500 * (fx - fy), 200 * (fy - fz)];
}

function deltaE76(a: Rgb, b: Rgb): number {
  const [l1, a1, b1] = rgbToLab(a);
  const [l2, a2, b2] = rgbToLab(b);
  return Math.hypot(l1 - l2, a1 - a2, b1 - b2);
}

function hueGapDeg(a: Rgb, b: Rgb): number {
  const ha = hueOfCssColor(`rgb(${a[0]}, ${a[1]}, ${a[2]})`);
  const hb = hueOfCssColor(`rgb(${b[0]}, ${b[1]}, ${b[2]})`);
  if (ha === null || hb === null) return 0;
  const diff = Math.abs(ha - hb);
  return Math.min(diff, 360 - diff);
}

function parseCssThemeTokens(css: string, selector: string): Record<string, Rgb> {
  const idx = css.indexOf(selector);
  assert.ok(idx >= 0, `未找到样式块：${selector}`);
  const start = css.indexOf('{', idx);
  const end = css.indexOf('}', start);
  const block = css.slice(start + 1, end);
  const result: Record<string, Rgb> = {};
  for (const match of block.matchAll(/(--c-[a-z-]+)\s*:\s*(\d+)\s+(\d+)\s+(\d+)\s*;/g)) {
    result[match[1]] = [Number(match[2]), Number(match[3]), Number(match[4])];
  }
  return result;
}

test('adjacent semantic severity and domain tokens maintain unmistakable perceptual separation in both themes', () => {
  const css = readFileSync(resolve(process.cwd(), 'src/index.css'), 'utf8');
  const themes: Array<{ name: string; selector: string }> = [
    { name: 'dark', selector: "html[data-theme='dark']" },
    { name: 'light', selector: "html[data-theme='light']" },
  ];

  for (const { name, selector } of themes) {
    const t = parseCssThemeTokens(css, selector);
    const critVsHighHue = hueGapDeg(t['--c-security-critical'], t['--c-security-high']);
    const critVsHighDe = deltaE76(t['--c-security-critical'], t['--c-security-high']);
    assert.ok(
      critVsHighHue >= 25 && critVsHighDe >= 20,
      `[${name}] 危急(--c-security-critical) 与 高危(--c-security-high) 过于接近：色相差 ${critVsHighHue.toFixed(1)}° (<25°), ΔE=${critVsHighDe.toFixed(1)} (<20)；请拉开红与橙黄的色相与明度`,
    );

    const fgCritVsHighHue = hueGapDeg(t['--c-fg-critical'], t['--c-fg-high']);
    const fgCritVsHighDe = deltaE76(t['--c-fg-critical'], t['--c-fg-high']);
    assert.ok(
      fgCritVsHighHue >= 25 && fgCritVsHighDe >= 20,
      `[${name}] 危急前景(--c-fg-critical) 与 高危前景(--c-fg-high) 过于接近：色相差 ${fgCritVsHighHue.toFixed(1)}° (<25°), ΔE=${fgCritVsHighDe.toFixed(1)} (<20)`,
    );

    const privVsBaseHue = hueGapDeg(t['--c-privacy-sensitive'], t['--c-baseline']);
    const privVsBaseDe = deltaE76(t['--c-privacy-sensitive'], t['--c-baseline']);
    assert.ok(
      privVsBaseHue >= 45 && privVsBaseDe >= 30,
      `[${name}] 隐私侵犯(--c-privacy-sensitive) 与 正常基线(--c-baseline) 过于接近：色相差 ${privVsBaseHue.toFixed(1)}° (<45°), ΔE=${privVsBaseDe.toFixed(1)} (<30)；请勿将隐私青绿与基线绿混在同一色相区`,
    );

    const fgPrivVsBaseHue = hueGapDeg(t['--c-fg-sensitive'], t['--c-fg-baseline']);
    const fgPrivVsBaseDe = deltaE76(t['--c-fg-sensitive'], t['--c-fg-baseline']);
    assert.ok(
      fgPrivVsBaseHue >= 45 && fgPrivVsBaseDe >= 25,
      `[${name}] 隐私前景(--c-fg-sensitive) 与 基线前景(--c-fg-baseline) 过于接近：色相差 ${fgPrivVsBaseHue.toFixed(1)}° (<45°), ΔE=${fgPrivVsBaseDe.toFixed(1)} (<25)`,
    );

    for (const key of ['--c-privacy-sensitive', '--c-privacy-magenta', '--c-fg-sensitive', '--c-fg-magenta']) {
      const rgb = t[key];
      const h = hueOfCssColor(`rgb(${rgb[0]}, ${rgb[1]}, ${rgb[2]})`);
      if (h !== null) {
        assert.ok(h < 250 || h > 340, `[${name}] ${key} 色相 ${h.toFixed(1)}° 落入禁用紫/洋红区`);
      }
    }
  }
});

test('重复日志弹窗展示旧批次、UTC 时间和三种选择', () => {
  const html = renderToStaticMarkup(createElement(DuplicateLogModal, {
    batch: {
      batch_id: 'bat_12345678901234', name: '历史批次', mode: 'upload', platform: 'linux',
      status: 'completed', total_events: 20, total_alerts: 3,
      created_at: '2026-12-21T06:28:12Z', completed_at: null,
    },
    matchedFiles: ['Linux_2k.log'],
    busy: false,
    onChoose: () => {},
    onCancel: () => {},
  }));
  for (const text of [
    'role="dialog"', 'aria-modal="true"', '检测到重复日志',
    '该日志已经上传过了，是否需要接在旧的日志批次上？',
    '如果选择「否」，将新开一个批次记录。',
    '历史批次', '事件 20 · 告警 3', '2026-12-21 06:28:12 UTC', 'Linux_2k.log',
    '取消', '否，新开批次', '是，接到旧批次',
  ]) assert.ok(html.includes(text), text);
});

test('上传与推送预检、追加、新建和清空使用约定的接口与字段', async (t) => {
  const calls: RequestInit[] = [];
  const routes: string[] = [];
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    routes.push(`${init.method} ${url}`);
    calls.push(init);
    return Response.json({});
  });

  const files = [new File(['one'], 'a.log'), new File(['two'], 'b.log')];
  await checkUploadDuplicate(files, 'auth');
  await uploadLogs(files, { sourceType: 'auth', duplicateAction: 'append', targetBatchId: 'bat_old' });
  const sample = { platform: 'android' as const, source_type: 'logcat' as const, host: 'pixel-6', lines: ['one'] };
  await checkPushDuplicate(sample);
  await pushLogs({ ...sample, duplicate_action: 'new' });
  await pushLogs(sample, { duplicateAction: 'append', targetBatchId: 'bat_old' });
  await clearAllBatches();

  assert.deepEqual(routes, [
    'POST /api/v1/ingest/upload/check', 'POST /api/v1/ingest/upload',
    'POST /api/v1/ingest/push/check', 'POST /api/v1/ingest/push', 'POST /api/v1/ingest/push',
    'DELETE /api/v1/batches',
  ]);
  const check = calls[0].body;
  const upload = calls[1].body;
  assert.ok(check instanceof FormData && upload instanceof FormData);
  for (const form of [check, upload]) {
    assert.deepEqual(form.getAll('files').map((file) => (file as File).name), ['a.log', 'b.log']);
    assert.equal(form.get('source_type'), 'auth');
  }
  assert.equal(check.has('duplicate_action'), false);
  assert.equal(upload.get('duplicate_action'), 'append');
  assert.equal(upload.get('target_batch_id'), 'bat_old');
  assert.deepEqual(JSON.parse(String(calls[2].body)), sample);
  assert.deepEqual(JSON.parse(String(calls[3].body)), { ...sample, duplicate_action: 'new' });
  assert.deepEqual(JSON.parse(String(calls[4].body)), {
    ...sample, duplicate_action: 'append', target_batch_id: 'bat_old',
  });
});

test('MCP 连接配置片段、客户端 API 与外部 Agent 修复建议面板渲染正确', async (t) => {
  const endpoint = 'http://127.0.0.1:8000/mcp';
  const jsonNoAuth = JSON.parse(buildStreamableHttpJson(endpoint, false));
  assert.equal(jsonNoAuth.mcpServers.logsentinel.url, endpoint);
  assert.equal(jsonNoAuth.mcpServers.logsentinel.headers, undefined);

  const jsonAuth = JSON.parse(buildStreamableHttpJson(endpoint, true, 'ls_mcp_demo'));
  assert.equal(jsonAuth.mcpServers.logsentinel.headers.Authorization, 'Bearer ls_mcp_demo');

  assert.match(buildClaudeCodeCommand(endpoint, false), /claude mcp add --transport http logsentinel/);
  assert.match(buildClaudeCodeCommand(endpoint, true), /<YOUR_MCP_TOKEN>/);
  assert.match(buildCodexConfigToml(endpoint, true, 'ls_tok'), /http_headers = \{ Authorization = "Bearer ls_tok" \}/);
  assert.equal(JSON.parse(buildStdioJson('logsentinel-mcp')).mcpServers.logsentinel.command, 'logsentinel-mcp');

  const panelHtml = renderToStaticMarkup(
    createElement(AgentRemediationPanel, {
      remediations: [
        {
          remediation_id: 'rem_001',
          incident_id: 'inc_001',
          source: 'mcp_agent',
          agent_name: 'claude-sec',
          priority: 'immediate',
          summary: '立即阻断攻击源并轮换密钥',
          steps: [
            {
              title: '封禁来源 IP',
              detail: '添加 iptables 丢弃规则',
              command: 'sudo iptables -A INPUT -s 185.220.101.45 -j DROP',
              risk_note: '避免误封运维出口',
            },
          ],
          verification_steps: ['复核 auth.log 无新增登录成功记录'],
          proposed_status: 'investigating',
          created_at: '2026-12-22T06:00:00Z',
        },
      ],
    }),
  );
  for (const text of [
    '外部 Agent 修复建议', '立即处理', 'MCP · claude-sec',
    '立即阻断攻击源并轮换密钥', '封禁来源 IP',
    'sudo iptables -A INPUT -s 185.220.101.45 -j DROP',
    '避免误封运维出口', '复核 auth.log 无新增登录成功记录',
  ]) {
    assert.ok(panelHtml.includes(text), text);
  }
  assert.equal(renderToStaticMarkup(createElement(AgentRemediationPanel, { remediations: [] })), '');

  const routes: string[] = [];
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    routes.push(`${init.method} ${url}`);
    return Response.json({});
  });
  await getMcpConfig();
  await updateMcpConfig({ enabled: false });
  await rotateMcpToken();
  await testMcpConnection();
  assert.deepEqual(routes, [
    'GET /api/v1/system/mcp-config',
    'PUT /api/v1/system/mcp-config',
    'POST /api/v1/system/mcp-config/rotate-token',
    'POST /api/v1/system/mcp-config/test',
  ]);
});
