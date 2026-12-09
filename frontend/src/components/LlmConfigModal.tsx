import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  Loader2,
  Plug,
  SlidersHorizontal,
  Trash2,
  X,
} from 'lucide-react';
import {
  ApiRequestError,
  getLlmConfig,
  testLlmConfig,
  updateLlmConfig,
} from '../api/client';
import { useSoc } from '../context/SocContext';
import type { LlmConfigSource, LlmConfigTestResult, LlmConfigView } from '../types/api';

interface LlmPreset {
  id: string;
  label: string;
  baseUrl: string;
  model: string;
  hint?: string;
}

const LLM_PRESETS: readonly LlmPreset[] = [
  {
    id: 'openai',
    label: 'OpenAI',
    baseUrl: 'https://api.openai.com/v1',
    model: 'gpt-4o-mini',
  },
  {
    id: 'deepseek',
    label: 'DeepSeek',
    baseUrl: 'https://api.deepseek.com/v1',
    model: 'deepseek-chat',
  },
  {
    id: 'ollama',
    label: '本地 Ollama',
    baseUrl: 'http://localhost:11434/v1',
    model: 'qwen2.5:7b',
    hint: '本地 Ollama 无需真实密钥，在 API Key 处填入 ollama 即可启用。',
  },
  {
    id: 'siliconflow',
    label: '硅基流动',
    baseUrl: 'https://api.siliconflow.cn/v1',
    model: 'Qwen/Qwen2.5-72B-Instruct',
  },
];

const SOURCE_META: Record<LlmConfigSource, { label: string; className: string }> = {
  runtime: {
    label: '自定义配置生效',
    className: 'border-baseline/40 bg-baseline/10 text-baseline',
  },
  env: {
    label: '环境变量生效',
    className: 'border-info/40 bg-info/10 text-info',
  },
  unconfigured: {
    label: '离线模板兜底',
    className: 'border-caution/40 bg-caution/10 text-caution',
  },
};

export function LlmConfigModal() {
  const { llmConfigModalOpen, closeLlmConfigModal, refreshCapabilities } = useSoc();

  const [config, setConfig] = useState<LlmConfigView | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [baseUrl, setBaseUrl] = useState('');
  const [model, setModel] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [timeout, setTimeoutValue] = useState('20');
  const [showKey, setShowKey] = useState(false);
  const [clearSavedKey, setClearSavedKey] = useState(false);
  const [presetHint, setPresetHint] = useState<string | null>(null);

  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<LlmConfigTestResult | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveNotice, setSaveNotice] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);

  const applyView = useCallback((view: LlmConfigView) => {
    setConfig(view);
    setBaseUrl(view.base_url);
    setModel(view.model);
    setTimeoutValue(String(view.timeout || 20));
    setApiKey('');
    setShowKey(false);
    setClearSavedKey(false);
  }, []);

  useEffect(() => {
    if (!llmConfigModalOpen) return;
    let cancelled = false;

    setLoading(true);
    setLoadError(null);
    setTestResult(null);
    setSaveNotice(null);
    setPresetHint(null);

    getLlmConfig()
      .then((view) => {
        if (!cancelled) applyView(view);
      })
      .catch((error) => {
        if (!cancelled) {
          setLoadError(error instanceof Error ? error.message : '读取当前 LLM 配置失败');
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [llmConfigModalOpen, applyView]);

  useEffect(() => {
    if (!llmConfigModalOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') closeLlmConfigModal();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [llmConfigModalOpen, closeLlmConfigModal]);

  if (!llmConfigModalOpen) return null;

  const parsedTimeout = (): number => {
    const num = Number(timeout);
    if (!Number.isFinite(num)) return 20;
    return Math.min(120, Math.max(3, Math.round(num)));
  };

  const handleApplyPreset = (preset: LlmPreset) => {
    setBaseUrl(preset.baseUrl);
    setModel(preset.model);
    setPresetHint(preset.hint ?? null);
    setTestResult(null);
    setSaveNotice(null);
  };

  const handleTest = async () => {
    setTesting(true);
    setTestResult(null);
    setSaveNotice(null);
    try {
      const result = await testLlmConfig({
        base_url: baseUrl.trim() || undefined,
        model: model.trim() || undefined,
        api_key: clearSavedKey ? '' : apiKey.trim() || undefined,
        timeout: parsedTimeout(),
      });
      setTestResult(result);
    } catch (error) {
      const message =
        error instanceof ApiRequestError
          ? error.detail
          : error instanceof Error
            ? error.message
            : '连通性探测失败';
      setTestResult({
        ok: false,
        latency_ms: 0,
        model: model.trim(),
        base_url: baseUrl.trim(),
        message,
      });
    } finally {
      setTesting(false);
    }
  };

  const handleSave = async (event: React.FormEvent) => {
    event.preventDefault();
    setSaving(true);
    setSaveNotice(null);
    try {
      const updated = await updateLlmConfig({
        base_url: baseUrl.trim(),
        model: model.trim(),
        timeout: parsedTimeout(),
        api_key: clearSavedKey ? null : apiKey.trim() ? apiKey.trim() : null,
        clear_api_key: clearSavedKey,
      });
      applyView(updated);
      await refreshCapabilities();
      setSaveNotice({
        tone: 'ok',
        text:
          updated.status === 'connected'
            ? `配置已保存并生效（模型：${updated.model}），下次研判将立即使用。`
            : '配置已保存，当前未配置密钥，系统将使用离线模板兜底研判。',
      });
    } catch (error) {
      const message =
        error instanceof ApiRequestError
          ? error.detail
          : error instanceof Error
            ? error.message
            : '保存 LLM 配置失败';
      setSaveNotice({ tone: 'error', text: message });
    } finally {
      setSaving(false);
    }
  };

  const sourceMeta = config ? SOURCE_META[config.source] : null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="llm-config-modal-title"
      onClick={(event) => {
        if (event.target === event.currentTarget) closeLlmConfigModal();
      }}
    >
      <div className="panel w-full max-w-[560px] overflow-hidden border-line-strong bg-surface-raised">
        <div className="panel-head items-center bg-surface">
          <div className="flex min-w-0 items-center gap-2.5">
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-info/30 bg-info/10 text-info">
              <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 id="llm-config-modal-title" className="panel-title">
                  自定义 LLM 研判模型
                </h2>
                {sourceMeta ? (
                  <span
                    className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] leading-none ${sourceMeta.className}`}
                  >
                    {sourceMeta.label}
                  </span>
                ) : null}
              </div>
              <p className="panel-note">
                兼容所有 OpenAI Chat Completions 接口，保存后持久化到本地 SQLite 并即时生效
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={closeLlmConfigModal}
            className="rounded p-1 text-ink-faint transition-colors hover:bg-surface-raised hover:text-ink"
            aria-label="关闭模型配置弹窗"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <form onSubmit={(event) => void handleSave(event)} className="space-y-4 px-5 py-4">
          {loading ? (
            <div className="flex items-center gap-2 py-8 text-[12px] text-ink-muted">
              <Loader2 className="h-4 w-4 animate-spin text-info" aria-hidden="true" />
              正在读取当前 LLM 配置…
            </div>
          ) : (
            <>
              {loadError ? (
                <div className="flex items-start gap-2 rounded-md border border-security-critical/30 bg-security-critical/10 px-3 py-2 text-[12px] text-rose-300">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{loadError}</span>
                </div>
              ) : null}

              {/* 常用供应商预设 */}
              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="eyebrow">一键预设</span>
                  <span className="text-[11px] text-ink-faint">仅填充地址与模型，不覆盖已输入密钥</span>
                </div>
                <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
                  {LLM_PRESETS.map((preset) => {
                    const active =
                      baseUrl.trim() === preset.baseUrl && model.trim() === preset.model;
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        onClick={() => handleApplyPreset(preset)}
                        className={`rounded-md border px-2.5 py-1.5 text-left text-[12px] transition-colors ${
                          active
                            ? 'border-info/50 bg-info/10 text-info'
                            : 'border-line bg-canvas text-ink-muted hover:border-line-strong hover:text-ink'
                        }`}
                      >
                        <div className="font-medium leading-tight">{preset.label}</div>
                        <div className="mono mt-0.5 truncate text-[10px] text-ink-faint">
                          {preset.model}
                        </div>
                      </button>
                    );
                  })}
                </div>
                {presetHint ? (
                  <p className="mt-1.5 text-[11px] text-info/90">{presetHint}</p>
                ) : null}
              </div>

              {/* Base URL */}
              <div className="space-y-1">
                <label
                  htmlFor="llm-base-url"
                  className="block text-[12px] font-medium text-ink"
                >
                  API Base URL
                </label>
                <input
                  id="llm-base-url"
                  type="url"
                  value={baseUrl}
                  onChange={(event) => {
                    setBaseUrl(event.target.value);
                    setTestResult(null);
                  }}
                  placeholder="https://api.openai.com/v1"
                  className="field mono text-[12px]"
                  required
                />
                <p className="text-[11px] text-ink-faint">
                  填写至 <code className="mono text-ink-muted">/v1</code> 即可，系统将自动请求{' '}
                  <code className="mono text-ink-muted">/chat/completions</code>
                </p>
              </div>

              {/* Model & Timeout */}
              <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_120px]">
                <div className="space-y-1">
                  <label
                    htmlFor="llm-model"
                    className="block text-[12px] font-medium text-ink"
                  >
                    模型名称（Model）
                  </label>
                  <input
                    id="llm-model"
                    type="text"
                    value={model}
                    onChange={(event) => {
                      setModel(event.target.value);
                      setTestResult(null);
                    }}
                    placeholder="gpt-4o-mini / deepseek-chat / qwen2.5:7b"
                    className="field mono text-[12px]"
                    required
                  />
                </div>

                <div className="space-y-1">
                  <label
                    htmlFor="llm-timeout"
                    className="block text-[12px] font-medium text-ink"
                  >
                    超时（秒）
                  </label>
                  <input
                    id="llm-timeout"
                    type="number"
                    min={3}
                    max={120}
                    step={1}
                    value={timeout}
                    onChange={(event) => setTimeoutValue(event.target.value)}
                    className="field mono text-[12px]"
                  />
                </div>
              </div>

              {/* API Key */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <label
                    htmlFor="llm-api-key"
                    className="block text-[12px] font-medium text-ink"
                  >
                    API Key
                  </label>
                  {config?.has_api_key ? (
                    <span className="mono text-[11px] text-baseline">
                      已保存 {config.api_key_masked}
                    </span>
                  ) : (
                    <span className="text-[11px] text-ink-faint">未保存密钥（可留空走离线模板）</span>
                  )}
                </div>

                <div className="relative">
                  <input
                    id="llm-api-key"
                    type={showKey ? 'text' : 'password'}
                    value={apiKey}
                    disabled={clearSavedKey}
                    autoComplete="off"
                    onChange={(event) => {
                      setApiKey(event.target.value);
                      setTestResult(null);
                    }}
                    placeholder={
                      clearSavedKey
                        ? '保存后将清除已保存密钥并切回离线模板'
                        : config?.has_api_key
                          ? `已保存密钥 ${config.api_key_masked}，留空保持不变`
                          : 'sk-...'
                    }
                    className="field mono pr-9 text-[12px]"
                  />
                  <button
                    type="button"
                    onClick={() => setShowKey((prev) => !prev)}
                    disabled={clearSavedKey}
                    className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-ink-faint transition-colors hover:text-ink disabled:opacity-40"
                    aria-label={showKey ? '隐藏 API Key' : '显示 API Key'}
                  >
                    {showKey ? (
                      <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                    ) : (
                      <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                  </button>
                </div>

                {config?.has_api_key ? (
                  <label className="inline-flex cursor-pointer items-center gap-2 pt-0.5 text-[11px] text-ink-muted hover:text-ink">
                    <input
                      type="checkbox"
                      checked={clearSavedKey}
                      onChange={(event) => {
                        setClearSavedKey(event.target.checked);
                        if (event.target.checked) setApiKey('');
                        setTestResult(null);
                      }}
                      className="h-3.5 w-3.5 rounded border-line bg-canvas accent-rose-500"
                    />
                    <Trash2 className="h-3 w-3 text-rose-400/80" aria-hidden="true" />
                    <span>清除已保存密钥（切回离线模板兜底）</span>
                  </label>
                ) : null}
              </div>

              {/* 连通测试反馈 */}
              {testResult ? (
                <div
                  role="status"
                  className={`flex items-start gap-2 rounded-md border px-3 py-2 text-[12px] leading-relaxed ${
                    testResult.ok
                      ? 'border-baseline/35 bg-baseline/10 text-emerald-300'
                      : 'border-security-critical/35 bg-security-critical/10 text-rose-300'
                  }`}
                >
                  {testResult.ok ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-baseline" aria-hidden="true" />
                  ) : (
                    <AlertTriangle
                      className="mt-0.5 h-4 w-4 shrink-0 text-security-critical"
                      aria-hidden="true"
                    />
                  )}
                  <div className="min-w-0">
                    <p className="font-medium">
                      {testResult.ok
                        ? `连通成功 · ${testResult.latency_ms} ms`
                        : `连通失败${testResult.latency_ms > 0 ? ` · ${testResult.latency_ms} ms` : ''}`}
                    </p>
                    <p className="mt-0.5 break-words text-[11px] opacity-90">{testResult.message}</p>
                  </div>
                </div>
              ) : null}

              {/* 保存反馈 */}
              {saveNotice ? (
                <div
                  role="status"
                  className={`flex items-start gap-2 rounded-md border px-3 py-2 text-[12px] leading-relaxed ${
                    saveNotice.tone === 'ok'
                      ? 'border-baseline/35 bg-baseline/10 text-emerald-300'
                      : 'border-security-critical/35 bg-security-critical/10 text-rose-300'
                  }`}
                >
                  {saveNotice.tone === 'ok' ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-baseline" aria-hidden="true" />
                  ) : (
                    <AlertTriangle
                      className="mt-0.5 h-4 w-4 shrink-0 text-security-critical"
                      aria-hidden="true"
                    />
                  )}
                  <span>{saveNotice.text}</span>
                </div>
              ) : null}
            </>
          )}

          {/* 底部操作区 */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3">
            <button
              type="button"
              className="btn"
              disabled={loading || testing || saving}
              onClick={() => void handleTest()}
            >
              {testing ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin text-info" aria-hidden="true" />
              ) : (
                <Plug className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              {testing ? '测试连通中…' : '测试连通'}
            </button>

            <div className="flex items-center gap-2">
              <button
                type="button"
                className="btn"
                onClick={closeLlmConfigModal}
                disabled={saving}
              >
                取消
              </button>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={loading || saving}
              >
                {saving ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : null}
                {saving ? '保存中…' : '保存配置'}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
