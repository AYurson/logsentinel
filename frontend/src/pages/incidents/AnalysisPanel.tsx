import { AlertTriangle, Loader2, SlidersHorizontal, Sparkles } from 'lucide-react';
import { AnalysisSourceBadge, llmCapabilityLabel } from '../../components/soc/Badges';
import { MarkdownPanel } from '../../components/soc/MarkdownPanel';
import { formatUtcFull } from '../../lib/format';
import type { AnalysisSource, LlmCapability } from '../../types/api';

export interface AnalysisPanelProps {
  markdown: string | null;
  source: AnalysisSource | null;
  model: string | null;
  degradedReason: string | null;
  generatedAt: string | null;
  analyzing: boolean;
  error: string | null;
  llm: LlmCapability | null;
  onAnalyze: () => void;
  onOpenLlmConfig: () => void;
}

export function AnalysisPanel({
  markdown,
  source,
  model,
  degradedReason,
  generatedAt,
  analyzing,
  error,
  llm,
  onAnalyze,
  onOpenLlmConfig,
}: AnalysisPanelProps) {
  const llmStatus = llmCapabilityLabel(llm);
  const llmSummary = llm
    ? llm.status === 'connected'
      ? ` · ${llmStatus.label}（${llm.model}）`
      : ` · ${llmStatus.label}`
    : '';

  return (
    <section className="panel" aria-label="AI 与模板研判">
      <div className="panel-head flex-wrap">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="panel-title">AI / 模板研判</h3>
            <AnalysisSourceBadge source={source} />
            {model ? (
              <span className="chip" title="生成该研判的模型">
                {model}
              </span>
            ) : null}
          </div>
          <p className="panel-note">
            定性定级 / 链路复盘 / 影响评估 / 处置建议{llmSummary}
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          <button
            type="button"
            className="btn"
            onClick={onOpenLlmConfig}
            title="自定义 OpenAI 兼容模型、Base URL 与 API Key"
          >
            <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
            配置模型
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={onAnalyze}
            disabled={analyzing}
          >
            {analyzing ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            {analyzing ? '研判生成中…' : markdown ? '重新研判' : '一键智能研判'}
          </button>
        </div>
      </div>

      {degradedReason ? (
        <div
          role="status"
          className="flex items-start gap-2 border-b border-caution/25 bg-caution/5 px-4 py-2 text-[11px] leading-relaxed text-fg-caution"
        >
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 flex-none text-caution" aria-hidden="true" />
          <span>降级原因：{degradedReason}</span>
        </div>
      ) : null}
      {error ? (
        <div
          role="alert"
          className="border-b border-security-critical/25 bg-security-critical/5 px-4 py-2 text-[11px] leading-relaxed text-fg-critical"
        >
          研判请求失败：{error}
        </div>
      ) : null}

      <div className="px-4 py-3">
        {analyzing ? (
          <div className="flex items-center gap-2 py-6 text-[12px] text-ink-muted">
            <Loader2 className="h-3.5 w-3.5 animate-spin text-info" aria-hidden="true" />
            正在生成研判报告（优先调用 OpenAI 兼容接口，不可用时自动降级为本地模板）…
          </div>
        ) : markdown ? (
          <MarkdownPanel markdown={markdown} />
        ) : (
          <div className="py-6 text-center">
            <p className="text-[13px] text-ink-muted">该事件尚未生成研判报告</p>
            <p className="mx-auto mt-1 max-w-md text-[11px] leading-relaxed text-ink-faint">
              点击右上角「一键智能研判」，优先调用已配置的 OpenAI 兼容模型，不可达时自动降级为本地模板。
            </p>
          </div>
        )}
      </div>

      {generatedAt ? (
        <div className="mono border-t border-line px-4 py-2 text-[11px] text-ink-faint">
          生成时间 {formatUtcFull(generatedAt)} UTC
        </div>
      ) : null}
    </section>
  );
}
