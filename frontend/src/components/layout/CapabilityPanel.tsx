import { SlidersHorizontal } from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { cx } from '../../lib/format';
import { llmCapabilityLabel } from '../soc/Badges';

export function CapabilityPanel() {
  const { capabilities, openLlmConfigModal } = useSoc();
  const llm = capabilities?.llm ?? null;
  const llmMeta = llmCapabilityLabel(llm);

  return (
    <div className="shrink-0 border-t border-line p-3">
      <button
        type="button"
        onClick={openLlmConfigModal}
        className="capability-row group flex w-full items-center gap-2.5 rounded-lg border border-line bg-surface px-3 py-2.5 text-left transition-colors hover:border-line-strong hover:bg-surface-raised"
        title="自定义 OpenAI 兼容 LLM 模型与 API Key"
      >
        <SlidersHorizontal
          className="h-4 w-4 shrink-0 text-ink-faint/80 transition-colors group-hover:text-ink-muted"
          aria-hidden="true"
        />
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5 text-[12px] font-medium text-ink">
            <span>配置模型</span>
            <span className={cx('h-1.5 w-1.5 shrink-0 rounded-full', llmMeta.dot)} aria-hidden="true" />
          </div>
          <p className="mono mt-0.5 truncate text-[11px] text-ink-faint">
            {llm?.model || llmMeta.label}
          </p>
        </div>
      </button>
    </div>
  );
}
