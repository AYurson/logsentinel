import { SlidersHorizontal } from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { cx } from '../../lib/format';
import { llmCapabilityLabel } from '../soc/Badges';

export function CapabilityPanel() {
  const { capabilities, openLlmConfigModal } = useSoc();

  const parsers = capabilities?.parsers ?? null;
  const linux = parsers?.filter((item) => item.platform === 'linux') ?? [];
  const android = parsers?.filter((item) => item.platform === 'android') ?? [];
  const linuxReady = linux.length > 0 && linux.every((item) => item.status === 'ready');
  const androidReady = android.length > 0 && android.every((item) => item.status === 'ready');
  const llm = capabilities?.llm ?? null;
  const llmMeta = llmCapabilityLabel(llm);

  return (
    <div className="shrink-0 border-t border-line p-3">
      <div className="rounded-md border border-line bg-surface/60 p-3">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-medium text-ink-faint">平台能力</span>
          <span className="mono text-[11px] text-ink-faint">
            {parsers ? `${linux.length} + ${android.length}` : '--'}
          </span>
        </div>

        <div className="mt-2.5">
          <div className="flex items-center justify-between text-[12px]">
            <span className="flex items-center gap-1.5 text-ink">
              <span
                className={cx(
                  'h-1.5 w-1.5 shrink-0 rounded-full',
                  !parsers ? 'bg-ink-faint' : linuxReady ? 'bg-baseline' : 'bg-caution',
                )}
                aria-hidden="true"
              />
              Linux 三源
            </span>
            <span className={!parsers ? 'text-ink-faint' : linuxReady ? 'text-baseline' : 'text-caution'}>
              {!parsers ? '待探测' : linuxReady ? '已就绪' : '部分就绪'}
            </span>
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1">
            {linux.length > 0 ? (
              linux.map((item) => (
                <span
                  key={`${item.platform}-${item.source_type}`}
                  className="chip"
                  title={`${item.parser} · ${item.status}`}
                >
                  {item.source_type}
                </span>
              ))
            ) : (
              <span className="chip border-dashed text-ink-faint">未获取</span>
            )}
          </div>
        </div>

        <div className="mt-3 border-t border-line pt-2.5">
          <div className="flex items-center justify-between text-[12px]">
            <span className="flex items-center gap-1.5 text-ink-muted">
              <span
                className={cx(
                  'h-1.5 w-1.5 shrink-0 rounded-full',
                  !parsers ? 'bg-ink-faint' : androidReady ? 'bg-baseline' : 'bg-ink-faint',
                )}
                aria-hidden="true"
              />
              Android
            </span>
            <span className={cx('text-[11px]', androidReady ? 'text-baseline' : 'text-ink-faint')}>
              {!parsers ? '待探测' : androidReady ? '已就绪' : '二期预留'}
            </span>
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1">
            {android.length > 0 ? (
              android.map((item) => (
                <span
                  key={`${item.platform}-${item.source_type}`}
                  className={cx('chip', !androidReady && 'border-dashed')}
                  title={`${item.parser} · ${item.status}`}
                >
                  {item.source_type}
                </span>
              ))
            ) : (
              <span className="chip border-dashed text-ink-faint">未获取</span>
            )}
          </div>
        </div>

        <div className="mt-3 border-t border-line pt-2.5">
          <div className="flex items-center justify-between gap-1 text-[12px]">
            <span className="flex items-center gap-1.5 text-ink-muted">
              <span className={cx('h-1.5 w-1.5 shrink-0 rounded-full', llmMeta.dot)} aria-hidden="true" />
              LLM 研判
            </span>
            <button
              type="button"
              onClick={openLlmConfigModal}
              className="inline-flex items-center gap-1 rounded border border-line bg-canvas px-1.5 py-0.5 text-[11px] text-ink-muted transition-colors hover:border-info/50 hover:text-info"
              title="自定义 OpenAI 兼容 LLM 模型与 API Key"
            >
              <SlidersHorizontal className="h-3 w-3" aria-hidden="true" />
              配置模型
            </button>
          </div>
          <div className="mt-1.5 flex items-center justify-between gap-2 text-[11px]">
            <span className={llmMeta.text}>{llmMeta.label}</span>
            {llm ? (
              <span
                className="mono min-w-0 truncate text-ink-faint"
                title={`${llm.model} @ ${llm.base_url}`}
              >
                {llm.model}
              </span>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
}
