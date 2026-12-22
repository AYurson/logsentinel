import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  RotateCcw,
} from 'lucide-react';
import {
  analyzeIncident,
  getIncidentDetail,
  getIncidentGraph,
  listIncidents,
  updateIncidentStatus,
} from '../api/client';
import { INCIDENT_STATUS_LABELS, NODE_CATEGORY_LABELS, STAGE_LABELS } from '../components/soc/Badges';
import { useSoc } from '../context/SocContext';
import { downloadReport } from '../lib/export';
import { cx, describeError } from '../lib/format';
import type {
  AttackChainStep,
  EvidenceLine,
  GraphNode,
  IncidentAnalysis,
  IncidentDetail,
  IncidentGraph,
  IncidentPage,
  IncidentStatus,
  ReportFormat,
  RiskDomain,
  Severity,
} from '../types/api';
import { AgentRemediationPanel } from './incidents/AgentRemediationPanel';
import { AnalysisPanel } from './incidents/AnalysisPanel';
import { ChainGraphSection } from './incidents/ChainGraphSection';
import { EvidencePanel, type ActiveFocus } from './incidents/EvidencePanel';
import { IncidentHeader } from './incidents/IncidentHeader';
import {
  IncidentListPanel,
  sortIncidents,
  type EmptyKind,
  type FilterValue,
  type IncidentSortMode,
} from './incidents/IncidentListPanel';
import { InvestigationPlaceholder } from './incidents/InvestigationPlaceholder';

const PAGE_SIZE = 20;

type ViewMode = 'overview' | 'chain' | 'evidence' | 'analysis';

const VIEW_TABS: readonly { value: ViewMode; label: string }[] = [
  { value: 'overview', label: '全景' },
  { value: 'chain', label: '链路与图谱' },
  { value: 'evidence', label: '原始日志证据' },
  { value: 'analysis', label: '智能研判' },
];

function DetailSkeleton() {
  return (
    <div className="flex flex-col gap-4" aria-busy="true" aria-label="正在加载事件详情">
      <section className="panel px-4 py-4">
        <div className="h-4 w-40 animate-pulse rounded bg-surface-raised" />
        <div className="mt-3 h-5 w-2/3 animate-pulse rounded bg-surface-raised" />
        <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {[0, 1, 2, 3].map((index) => (
            <div key={index} className="h-10 animate-pulse rounded bg-surface-raised/70" />
          ))}
        </div>
      </section>
      <section className="panel px-4 py-4">
        <div className="h-4 w-32 animate-pulse rounded bg-surface-raised" />
        <div className="mt-3 h-[380px] animate-pulse rounded bg-surface-raised/60" />
      </section>
    </div>
  );
}

export function IncidentsPage() {
  const { selectedBatchId, batches, openLlmConfigModal, dataVersion, bumpDataVersion } =
    useSoc();
  const [searchParams, setSearchParams] = useSearchParams();
  const selectedId = searchParams.get('id');

  const [riskDomain, setRiskDomain] = useState<FilterValue<RiskDomain>>('all');
  const [severity, setSeverity] = useState<FilterValue<Severity>>('all');
  const [status, setStatus] = useState<FilterValue<IncidentStatus>>('all');
  const [sortMode, setSortMode] = useState<IncidentSortMode>('time');
  const [listOpen, setListOpen] = useState(false);
  const [page, setPage] = useState(1);
  const [listReloadToken, setListReloadToken] = useState(0);
  const [listState, setListState] = useState<{ key: string; data: IncidentPage } | null>(null);
  const [listFetching, setListFetching] = useState(true);
  const [listError, setListError] = useState<string | null>(null);

  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [graph, setGraph] = useState<IncidentGraph | null>(null);
  const [detailFetching, setDetailFetching] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [graphError, setGraphError] = useState<string | null>(null);
  const [detailReloadToken, setDetailReloadToken] = useState(0);

  const [view, setView] = useState<ViewMode>('overview');
  const [focus, setFocus] = useState<{ kind: 'step' | 'node'; id: string } | null>(null);
  const [evidenceSort, setEvidenceSort] = useState<'time' | 'line'>('time');

  const [analysis, setAnalysis] = useState<IncidentAnalysis | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [analysisError, setAnalysisError] = useState<string | null>(null);

  const [statusSaving, setStatusSaving] = useState<IncidentStatus | null>(null);
  const [statusNote, setStatusNote] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);
  const [exportingFormat, setExportingFormat] = useState<ReportFormat | null>(null);
  const [exportNotice, setExportNotice] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);

  const listRequestRef = useRef(0);
  const detailRequestRef = useRef(0);
  const analyzeAbortRef = useRef<AbortController | null>(null);
  const deepLinkRef = useRef<string | null>(selectedId);
  const validatedKeyRef = useRef<string | null>(null);
  const detailPaneRef = useRef<HTMLDivElement | null>(null);
  const evidencePanelRef = useRef<HTMLDivElement | null>(null);
  const tabButtonRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const selectedBatch = useMemo(
    () => batches.find((batch) => batch.batch_id === selectedBatchId) ?? null,
    [batches, selectedBatchId],
  );

  const isBaselineBatch = useMemo(() => {
    if (!selectedBatch || selectedBatch.status !== 'completed') return false;
    if (/基线|baseline|零误报/i.test(selectedBatch.name)) return true;
    return selectedBatch.total_alerts === 0 && selectedBatch.total_events > 0;
  }, [selectedBatch]);

  const hasActiveFilters = riskDomain !== 'all' || severity !== 'all' || status !== 'all';
  const listKey = `${selectedBatchId ?? '*'}|${riskDomain}|${severity}|${status}|${page}`;
  const list = listState?.key === listKey ? listState.data : null;
  const sortedItems = useMemo(
    () => (list ? sortIncidents(list.items, sortMode) : []),
    [list, sortMode],
  );
  const currentIndex = useMemo(
    () => (selectedId ? sortedItems.findIndex((item) => item.incident_id === selectedId) : -1),
    [sortedItems, selectedId],
  );

  const resetFilters = useCallback(() => {
    setRiskDomain('all');
    setSeverity('all');
    setStatus('all');
  }, []);

  /**
   * onlyScrollOnUserAction=true 时才在移动端平滑滚入详情区，防止首次深链挂载就跳过筛选条和列表。
   */
  const selectIncident = useCallback(
    (incidentId: string | null, scrollIntoView = false) => {
      const next = new URLSearchParams(searchParams);
      if (incidentId) next.set('id', incidentId);
      else next.delete('id');
      setSearchParams(next, { replace: true });
      if (
        scrollIntoView &&
        incidentId &&
        typeof window !== 'undefined' &&
        window.matchMedia('(max-width: 1023px)').matches
      ) {
        window.requestAnimationFrame(() => {
          detailPaneRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        });
      }
    },
    [searchParams, setSearchParams],
  );

  useEffect(() => {
    setPage(1);
  }, [selectedBatchId, riskDomain, severity, status]);

  useEffect(() => {
    const requestId = ++listRequestRef.current;
    let cancelled = false;
    setListFetching(true);
    void (async () => {
      try {
        const data = await listIncidents({
          batch_id: selectedBatchId ?? undefined,
          risk_domain: riskDomain === 'all' ? undefined : riskDomain,
          severity: severity === 'all' ? undefined : severity,
          status: status === 'all' ? undefined : status,
          page,
          page_size: PAGE_SIZE,
        });
        if (cancelled || requestId !== listRequestRef.current) return;
        setListState({ key: listKey, data });
        setListError(null);
        if (data.items.length === 0 && page > 1) setPage(1);
      } catch (error) {
        if (cancelled || requestId !== listRequestRef.current) return;
        setListState({ key: listKey, data: { items: [], total: 0, page, page_size: PAGE_SIZE } });
        setListError(describeError(error));
      } finally {
        if (!cancelled && requestId === listRequestRef.current) setListFetching(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [selectedBatchId, riskDomain, severity, status, page, listKey, dataVersion, listReloadToken]);

  useEffect(() => {
    if (!list) return;
    if (validatedKeyRef.current === listKey && selectedId) return;
    validatedKeyRef.current = listKey;
    if (list.items.length === 0) {
      if (selectedId && !(deepLinkRef.current && deepLinkRef.current === selectedId)) {
        selectIncident(null);
      }
      return;
    }
    if (selectedId && list.items.some((item) => item.incident_id === selectedId)) return;
    if (deepLinkRef.current && deepLinkRef.current === selectedId) return;
    selectIncident(list.items[0].incident_id);
  }, [list, listKey, selectedId, selectIncident]);

  useEffect(() => {
    analyzeAbortRef.current?.abort();
    analyzeAbortRef.current = null;
    setAnalyzing(false);
    setFocus(null);
    setAnalysis(null);
    setAnalysisError(null);
    setStatusNote(null);
    setView('overview');
  }, [selectedId]);

  useEffect(() => {
    return () => {
      analyzeAbortRef.current?.abort();
      analyzeAbortRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      setGraph(null);
      setDetailError(null);
      setGraphError(null);
      setDetailFetching(false);
      return;
    }
    const requestId = ++detailRequestRef.current;
    let cancelled = false;
    setDetailFetching(true);
    setDetailError(null);
    setGraphError(null);

    void (async () => {
      const [detailResult, graphResult] = await Promise.allSettled([
        getIncidentDetail(selectedId),
        getIncidentGraph(selectedId),
      ]);
      if (cancelled || requestId !== detailRequestRef.current) return;
      if (detailResult.status === 'fulfilled') {
        setDetail(detailResult.value);
      } else {
        setDetail(null);
        setDetailError(describeError(detailResult.reason));
      }
      if (graphResult.status === 'fulfilled') {
        setGraph(graphResult.value);
      } else {
        setGraph(null);
        setGraphError(describeError(graphResult.reason));
      }
      if (deepLinkRef.current === selectedId) deepLinkRef.current = null;
      setDetailFetching(false);
    })();

    return () => {
      cancelled = true;
    };
  }, [selectedId, dataVersion, detailReloadToken]);

  const activeDetail = detail && detail.incident_id === selectedId ? detail : null;
  const activeGraph = graph && graph.incident_id === selectedId ? graph : null;
  const activeAnalysis = analysis && analysis.incident_id === selectedId ? analysis : null;

  const activeFocus = useMemo<ActiveFocus | null>(() => {
    if (!focus || !activeDetail) return null;
    if (focus.kind === 'step') {
      const step = activeDetail.timeline.find((item) => item.alert_id === focus.id);
      if (!step) return null;
      const stage = step.stage ? (STAGE_LABELS[step.stage] ?? step.stage) : '未分类阶段';
      return {
        kind: 'step',
        id: step.alert_id,
        label: step.title,
        sub: `${stage} · ${step.rule_id}`,
        eventIds: step.event_ids,
      };
    }
    const node = activeGraph?.nodes.find((item) => item.id === focus.id);
    if (!node) return null;
    return {
      kind: 'node',
      id: node.id,
      label: node.name,
      sub: NODE_CATEGORY_LABELS[node.category] ?? node.category,
      eventIds: node.event_ids,
    };
  }, [focus, activeDetail, activeGraph]);

  const evidence = activeDetail?.evidence ?? [];
  const visibleEvidence = useMemo(() => {
    const filtered = activeFocus
      ? evidence.filter((line) => activeFocus.eventIds.includes(line.event_id))
      : evidence;
    const dedupMap = new Map<string, EvidenceLine>();
    for (const line of filtered) {
      const existing = dedupMap.get(line.event_id);
      if (!existing) {
        dedupMap.set(line.event_id, line);
      } else {
        const mergedHighlights = Array.from(new Set([...existing.highlights, ...line.highlights]));
        dedupMap.set(line.event_id, { ...existing, highlights: mergedHighlights });
      }
    }
    const base = Array.from(dedupMap.values());
    if (evidenceSort === 'time') return base;
    return [...base].sort(
      (a, b) => a.line_number - b.line_number || a.timestamp.localeCompare(b.timestamp),
    );
  }, [evidence, activeFocus, evidenceSort]);

  const handleStatusChange = useCallback(
    async (next: IncidentStatus) => {
      if (!activeDetail || next === activeDetail.status || statusSaving) return;
      setStatusSaving(next);
      setStatusNote(null);
      try {
        const updated = await updateIncidentStatus(activeDetail.incident_id, { status: next });
        setDetail((previous) =>
          previous && previous.incident_id === updated.incident_id
            ? { ...previous, ...updated }
            : previous,
        );
        setStatusNote({
          tone: 'ok',
          text: `已流转为「${INCIDENT_STATUS_LABELS[updated.status]}」`,
        });
        bumpDataVersion();
      } catch (error) {
        setStatusNote({ tone: 'error', text: `状态更新失败：${describeError(error)}` });
      } finally {
        setStatusSaving(null);
      }
    },
    [activeDetail, statusSaving, bumpDataVersion],
  );

  const handleAnalyze = useCallback(async () => {
    if (!activeDetail || analyzing) return;
    analyzeAbortRef.current?.abort();
    const controller = new AbortController();
    analyzeAbortRef.current = controller;
    setAnalyzing(true);
    setAnalysisError(null);
    try {
      const result = await analyzeIncident(activeDetail.incident_id, controller.signal);
      if (controller.signal.aborted) return;
      setAnalysis(result);
      setDetail((previous) =>
        previous && previous.incident_id === result.incident_id
          ? {
              ...previous,
              analysis_source: result.analysis_source,
              analysis_markdown: result.markdown,
            }
          : previous,
      );
      bumpDataVersion();
    } catch (error) {
      if (controller.signal.aborted || (error instanceof Error && error.name === 'AbortError')) {
        return;
      }
      setAnalysisError(describeError(error));
    } finally {
      if (analyzeAbortRef.current === controller) {
        analyzeAbortRef.current = null;
        setAnalyzing(false);
      }
    }
  }, [activeDetail, analyzing, bumpDataVersion]);

  const runExport = useCallback(
    async (format: ReportFormat, incidentId?: string) => {
      setExportingFormat(format);
      setExportNotice(null);
      try {
        const filename = await downloadReport({
          format,
          batch_id: incidentId ? undefined : (selectedBatchId ?? undefined),
          incident_id: incidentId,
        });
        setExportNotice({ tone: 'ok', text: `已导出审计报告：${filename}` });
      } catch (error) {
        setExportNotice({ tone: 'error', text: `导出失败：${describeError(error)}` });
      } finally {
        setExportingFormat(null);
      }
    },
    [selectedBatchId],
  );

  const applyFocus = useCallback((next: { kind: 'step' | 'node'; id: string } | null) => {
    setFocus(next);
    if (!next) return;
    window.requestAnimationFrame(() => {
      evidencePanelRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
  }, []);

  const handleSelectStep = useCallback(
    (step: AttackChainStep) => {
      if (focus?.kind === 'step' && focus.id === step.alert_id) {
        applyFocus(null);
        return;
      }
      applyFocus({ kind: 'step', id: step.alert_id });
    },
    [focus, applyFocus],
  );

  const handleSelectNode = useCallback(
    (node: GraphNode | null) => {
      applyFocus(node ? { kind: 'node', id: node.id } : null);
    },
    [applyFocus],
  );

  const emptyKind: EmptyKind | null = (() => {
    if (listError && (!list || list.items.length === 0)) return 'error';
    if (!list || list.items.length > 0) return null;
    if (selectedBatch && (selectedBatch.status === 'running' || selectedBatch.status === 'pending')) {
      return 'running';
    }
    if (isBaselineBatch) return 'baseline';
    if (hasActiveFilters) return 'filtered';
    return 'no-data';
  })();

  const showChain = view === 'overview' || view === 'chain';
  const showEvidence = view !== 'analysis';
  const showAnalysis = view === 'overview' || view === 'analysis';

  const analysisMarkdown = activeAnalysis?.markdown ?? activeDetail?.analysis_markdown ?? null;
  const analysisSource = activeAnalysis?.analysis_source ?? activeDetail?.analysis_source ?? null;

  const detailPane = (() => {
    if (activeDetail) {
      return (
        <>
          <IncidentHeader
            detail={activeDetail}
            statusSaving={statusSaving}
            statusNote={statusNote}
            exportingFormat={exportingFormat}
            onChangeStatus={handleStatusChange}
            onExport={(fmt) => void runExport(fmt, activeDetail.incident_id)}
            syncing={detailFetching}
          />

          <nav
            className="flex flex-wrap items-center gap-1 border-b border-line"
            role="tablist"
            aria-label="事件调查视图分区"
          >
            {VIEW_TABS.map((tab, tabIdx) => {
              const active = view === tab.value;
              const count =
                tab.value === 'chain'
                  ? activeDetail.timeline.length
                  : tab.value === 'evidence'
                    ? evidence.length
                    : null;
              return (
                <button
                  key={tab.value}
                  ref={(el) => {
                    tabButtonRefs.current[tabIdx] = el;
                  }}
                  id={`incident-tab-${tab.value}`}
                  type="button"
                  role="tab"
                  tabIndex={active ? 0 : -1}
                  aria-selected={active}
                  aria-controls="incident-tabpanel"
                  onClick={() => setView(tab.value)}
                  onKeyDown={(event) => {
                    let nextIdx: number | null = null;
                    if (event.key === 'ArrowRight') nextIdx = (tabIdx + 1) % VIEW_TABS.length;
                    else if (event.key === 'ArrowLeft')
                      nextIdx = (tabIdx - 1 + VIEW_TABS.length) % VIEW_TABS.length;
                    else if (event.key === 'Home') nextIdx = 0;
                    else if (event.key === 'End') nextIdx = VIEW_TABS.length - 1;
                    if (nextIdx === null) return;
                    event.preventDefault();
                    setView(VIEW_TABS[nextIdx].value);
                    tabButtonRefs.current[nextIdx]?.focus();
                  }}
                  className={cx(
                    'relative inline-flex items-center gap-1.5 px-3 py-2 text-[12px] transition-colors',
                    active ? 'text-ink' : 'text-ink-muted hover:text-ink',
                  )}
                >
                  {tab.label}
                  {count !== null ? (
                    <span className="mono text-[11px] text-ink-faint">{count}</span>
                  ) : null}
                  {tab.value === 'analysis' ? (
                    <>
                      {(activeDetail.remediations?.length ?? 0) > 0 ? (
                        <span className="mono text-[11px] text-ink-faint">
                          {activeDetail.remediations!.length}
                        </span>
                      ) : null}
                      <span
                        className={cx(
                          'h-1.5 w-1.5 rounded-full',
                          analysisMarkdown || (activeDetail.remediations?.length ?? 0) > 0
                            ? 'bg-info'
                            : 'bg-line-strong',
                        )}
                        title={analysisMarkdown ? '已生成研判报告' : '尚未研判'}
                        aria-hidden="true"
                      />
                    </>
                  ) : null}
                  {active ? (
                    <span
                      className="absolute inset-x-2 bottom-0 h-[2px] dark:h-px rounded-full bg-info"
                      aria-hidden="true"
                    />
                  ) : null}
                </button>
              );
            })}
          </nav>

          <div
            id="incident-tabpanel"
            role="tabpanel"
            tabIndex={0}
            aria-labelledby={`incident-tab-${view}`}
            className="space-y-4 focus:outline-none"
          >
            {showChain ? (
              <ChainGraphSection
                detail={activeDetail}
                graph={activeGraph}
                graphLoading={detailFetching && !activeGraph}
                graphError={graphError}
                activeAlertId={activeFocus?.kind === 'step' ? activeFocus.id : null}
                selectedNodeId={activeFocus?.kind === 'node' ? activeFocus.id : null}
                onSelectStep={handleSelectStep}
                onSelectNode={handleSelectNode}
              />
            ) : null}

            {showEvidence ? (
              <EvidencePanel
                panelRef={evidencePanelRef}
                total={evidence.length}
                lines={visibleEvidence}
                focus={activeFocus}
                sort={evidenceSort}
                onSortChange={setEvidenceSort}
                onClearFocus={() => applyFocus(null)}
              />
            ) : null}

            {showAnalysis ? (
              <>
                <AnalysisPanel
                  markdown={analysisMarkdown}
                  source={analysisSource}
                  model={activeAnalysis?.model ?? null}
                  degradedReason={activeAnalysis?.degraded_reason ?? null}
                  generatedAt={activeAnalysis?.generated_at ?? null}
                  analyzing={analyzing}
                  error={analysisError}
                  onAnalyze={handleAnalyze}
                  onOpenLlmConfig={openLlmConfigModal}
                />
                <AgentRemediationPanel remediations={activeDetail.remediations ?? []} />
              </>
            ) : null}
          </div>
        </>
      );
    }

    if (selectedId && detailFetching) return <DetailSkeleton />;

    if (selectedId && detailError) {
      return (
        <section className="panel flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
          <AlertTriangle className="h-5 w-5 text-security-critical" aria-hidden="true" />
          <h2 className="display-title text-[14px] font-medium text-ink">事件详情加载失败</h2>
          <p className="max-w-md break-words text-[12px] leading-relaxed text-ink-muted">
            {detailError}
          </p>
          <div className="flex flex-wrap items-center justify-center gap-2">
            <button
              type="button"
              className="btn"
              onClick={() => setDetailReloadToken((token) => token + 1)}
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              重试
            </button>
            <button type="button" className="btn" onClick={() => selectIncident(null)}>
              返回事件列表
            </button>
          </div>
        </section>
      );
    }

    return (
      <InvestigationPlaceholder
        kind={emptyKind ?? 'idle'}
        batch={selectedBatch}
        error={listError}
        hasActiveFilters={hasActiveFilters}
        exportingFormat={exportingFormat}
        onResetFilters={resetFilters}
        onRetry={() => setListReloadToken((token) => token + 1)}
        onExport={(fmt) => void runExport(fmt)}
      />
    );
  })();

  const totalIncidents = list?.total ?? 0;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className={cx('btn', listOpen && 'btn-active')}
            aria-expanded={listOpen}
            aria-controls="incident-list-sidebar"
            onClick={() => setListOpen((open) => !open)}
          >
            {listOpen ? (
              <PanelLeftClose className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <PanelLeftOpen className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>事件列表</span>
            <span className="mono text-[11px] text-ink-faint">{totalIncidents}</span>
          </button>

          {hasActiveFilters ? (
            <button type="button" className="btn" onClick={resetFilters}>
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              重置筛选
            </button>
          ) : null}

          {exportNotice ? (
            <span
              role="status"
              className={cx(
                'text-[12px]',
                exportNotice.tone === 'error' ? 'text-fg-critical' : 'text-fg-baseline',
              )}
            >
              {exportNotice.text}
            </span>
          ) : null}
        </div>

        {sortedItems.length > 1 && currentIndex >= 0 ? (
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              className="btn"
              disabled={currentIndex <= 0}
              onClick={() => selectIncident(sortedItems[currentIndex - 1].incident_id)}
            >
              <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
              上一件
            </button>
            <span className="mono px-1.5 text-[12px] text-ink-faint">
              {currentIndex + 1} / {sortedItems.length}
            </span>
            <button
              type="button"
              className="btn"
              disabled={currentIndex >= sortedItems.length - 1}
              onClick={() => selectIncident(sortedItems[currentIndex + 1].incident_id)}
            >
              下一件
              <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        ) : null}
      </div>

      <div
        className={cx(
          'grid gap-4 lg:items-start',
          listOpen ? 'lg:grid-cols-[320px_minmax(0,1fr)]' : 'grid-cols-1',
        )}
      >
        {listOpen ? (
          <div id="incident-list-sidebar" className="min-w-0">
            <IncidentListPanel
              list={list}
              fetching={listFetching}
              error={listError}
              selectedId={selectedId}
              sortMode={sortMode}
              onSortModeChange={setSortMode}
              onSelect={(id) => {
                selectIncident(id, true);
                if (typeof window !== 'undefined' && window.matchMedia('(max-width: 1023px)').matches) {
                  setListOpen(false);
                }
              }}
              page={page}
              onPageChange={setPage}
              emptyKind={emptyKind}
              batch={selectedBatch}
              riskDomain={riskDomain}
              severity={severity}
              status={status}
              onRiskDomainChange={setRiskDomain}
              onSeverityChange={setSeverity}
              onStatusChange={setStatus}
              hasActiveFilters={hasActiveFilters}
              onResetFilters={resetFilters}
              onRetry={() => setListReloadToken((token) => token + 1)}
              exportingFormat={exportingFormat}
              onExport={(fmt) => void runExport(fmt)}
              onClose={() => setListOpen(false)}
            />
          </div>
        ) : null}
        <div
          ref={detailPaneRef}
          className="flex min-w-0 scroll-mt-[calc(var(--header-h,56px)+12px)] flex-col gap-4"
        >
          {detailPane}
        </div>
      </div>
    </div>
  );
}
