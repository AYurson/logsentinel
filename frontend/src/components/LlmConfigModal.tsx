import { useCallback, useEffect, useRef, useState } from 'react';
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
import { ApiRequestError, getLlmConfig, testLlmConfig, updateLlmConfig } from '../api/client';
import { useSoc } from '../context/SocContext';
import { cx } from '../lib/format';
import type { LlmConfigTestResult, LlmConfigView } from '../types/api';
import { LlmConfigSourceBadge } from './soc/Badges';

const DEFAULT_TIMEOUT_SECONDS = 90;
const MIN_TIMEOUT_SECONDS = 3;
const MAX_TIMEOUT_SECONDS = 300;

/** 把表单超时文本解析为合法整数秒；空值或非数字回退默认 90s（避免 Number("")===0 误钳到 3s）。 */
export function parseLlmTimeoutInput(raw: string): number {
  const trimmed = raw.trim();
  if (!trimmed) return DEFAULT_TIMEOUT_SECONDS;
  const num = Number(trimmed);
  if (!Number.isFinite(num)) return DEFAULT_TIMEOUT_SECONDS;
  return Math.min(MAX_TIMEOUT_SECONDS, Math.max(MIN_TIMEOUT_SECONDS, Math.round(num)));
}

interface LlmPreset {
  id: string;
  label: string;
  baseUrl: string;
  model: string;
  shortModel: string;
  hint?: string;
}

const LLM_PRESETS: readonly LlmPreset[] = [
  {
    id: 'openai',
    label: 'OpenAI',
    baseUrl: 'https://api.openai.com/v1',
    model: 'gpt-4o-mini',
    shortModel: 'gpt-4o-mini',
  },
  {
    id: 'deepseek',
    label: 'DeepSeek',
    baseUrl: 'https://api.deepseek.com/v1',
    model: 'deepseek-chat',
    shortModel: 'deepseek-chat',
  },
  {
    id: 'ollama',
    label: '本地 Ollama',
    baseUrl: 'http://localhost:11434/v1',
    model: 'qwen2.5:7b',
    shortModel: 'qwen2.5:7b',
    hint: '本地 Ollama 无需真实密钥，在 API Key 处填入 ollama 即可启用。',
  },
  {
    id: 'siliconflow',
    label: '硅基流动',
    baseUrl: 'https://api.siliconflow.cn/v1',
    model: 'Qwen/Qwen2.5-72B-Instruct',
    shortModel: 'Qwen2.5-72B',
  },
];

export function LlmConfigModal() {
  const { llmConfigModalOpen, closeLlmConfigModal, refreshCapabilities } = useSoc();

  const [config, setConfig] = useState<LlmConfigView | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [baseUrl, setBaseUrl] = useState('');
  const [model, setModel] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [timeout, setTimeoutValue] = useState(String(DEFAULT_TIMEOUT_SECONDS));
  const [showKey, setShowKey] = useState(false);
  const [clearSavedKey, setClearSavedKey] = useState(false);
  const [presetHint, setPresetHint] = useState<string | null>(null);

  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<LlmConfigTestResult | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveNotice, setSaveNotice] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);

  const dialogRef = useRef<HTMLDivElement>(null);
  const firstInputRef = useRef<HTMLInputElement>(null);
  const openerRef = useRef<HTMLElement | null>(null);
  const testAbortRef = useRef<AbortController | null>(null);

  const applyView = useCallback((view: LlmConfigView) => {
    setConfig(view);
    setBaseUrl(view.base_url);
    setModel(view.model);
    setTimeoutValue(String(view.timeout || DEFAULT_TIMEOUT_SECONDS));
    setApiKey('');
    setShowKey(false);
    setClearSavedKey(false);
  }, []);

  useEffect(() => {
    if (!llmConfigModalOpen) return;
    let cancelled = false;

    openerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    testAbortRef.current?.abort();
    testAbortRef.current = null;
    setTesting(false);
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
        if (!cancelled) {
          setLoading(false);
          window.requestAnimationFrame(() => firstInputRef.current?.focus());
        }
      });

    return () => {
      cancelled = true;
      testAbortRef.current?.abort();
      testAbortRef.current = null;
      setTesting(false);
    };
  }, [llmConfigModalOpen, applyView]);

  // Esc 关闭、背景滚动锁、Tab 焦点圈闭与关闭后归还焦点
  useEffect(() => {
    if (!llmConfigModalOpen) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        closeLlmConfigModal();
        return;
      }
      if (event.key !== 'Tab' || !dialogRef.current) return;
      const focusables = Array.from(
        dialogRef.current.querySelectorAll<HTMLElement>(
          'button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      );
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      document.removeEventListener('keydown', onKeyDown);
      openerRef.current?.focus();
    };
  }, [llmConfigModalOpen, closeLlmConfigModal]);

  if (!llmConfigModalOpen) return null;

  const parsedTimeout = (): number => parseLlmTimeoutInput(timeout);

  const hasUnsavedChanges =
    config !== null &&
    (baseUrl.trim() !== config.base_url ||
      model.trim() !== config.model ||
      parsedTimeout() !== Math.round(config.timeout) ||
      Boolean(apiKey.trim()) ||
      clearSavedKey);

  const handleApplyPreset = (preset: LlmPreset) => {
    setBaseUrl(preset.baseUrl);
    setModel(preset.model);
    const trimmedTimeout = timeout.trim();
    const currentTimeout = trimmedTimeout ? Number(trimmedTimeout) : Number.NaN;
    if (!Number.isFinite(currentTimeout) || currentTimeout < 60) {
      setTimeoutValue(String(DEFAULT_TIMEOUT_SECONDS));
    }
    setPresetHint(preset.hint ?? null);
    setTestResult(null);
    setSaveNotice(null);
  };

  const handleTest = async () => {
    testAbortRef.current?.abort();
    const controller = new AbortController();
    testAbortRef.current = controller;
    setTesting(true);
    setTestResult(null);
    setSaveNotice(null);
    try {
      const result = await testLlmConfig(
        {
          base_url: baseUrl.trim() || undefined,
          model: model.trim() || undefined,
          api_key: clearSavedKey ? '' : apiKey.trim() || undefined,
          timeout: parsedTimeout(),
        },
        controller.signal,
      );
      if (controller.signal.aborted) return;
      setTestResult(result);
    } catch (error) {
      if (controller.signal.aborted || (error instanceof Error && error.name === 'AbortError')) {
        return;
      }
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
      if (testAbortRef.current === controller) {
        testAbortRef.current = null;
        setTesting(false);
      }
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

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 dark:bg-black/50 dark:backdrop-blur-md p-3 sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="llm-config-modal-title"
      onClick={(event) => {
        if (event.target === event.currentTarget) closeLlmConfigModal();
      }}
    >
      <div
        ref={dialogRef}
        className="glass-overlay panel max-h-[92vh] w-full max-w-[560px] overflow-y-auto border-line-strong bg-surface-raised"
      >
        <div className="panel-head items-center bg-surface">
          <div className="flex min-w-0 items-center gap-2.5">
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-line-strong bg-surface-raised text-ink-muted">
              <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 id="llm-config-modal-title" className="panel-title">
                  自定义 LLM 研判模型
                </h2>
                {config ? <LlmConfigSourceBadge source={config.source} /> : null}
              </div>
              <p className="panel-note">
                OpenAI 兼容接口 · 保存后即时生效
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
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-md border border-security-critical/30 bg-security-critical/10 px-3 py-2 text-[12px] text-fg-critical"
                >
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{loadError}</span>
                </div>
              ) : null}

              <div>
                <div className="mb-1.5 flex items-center justify-between gap-2">
                  <span className="text-[11px] font-medium text-ink-muted">一键预设</span>
                  <span className="text-[11px] text-ink-faint">仅填充地址与模型，保留已输入密钥</span>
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
                        title={`${preset.label} · ${preset.model}`}
                        className={cx(
                          'rounded-md border px-2.5 py-1.5 text-left text-[12px] transition-colors',
                          active
                            ? 'border-info/50 bg-info/10 text-info'
                            : 'border-line bg-canvas text-ink-muted hover:border-line-strong hover:text-ink',
                        )}
                      >
                        <div className="font-medium leading-tight">{preset.label}</div>
                        <div className="mono mt-0.5 truncate text-[11px] text-ink-faint">
                          {preset.shortModel}
                        </div>
                      </button>
                    );
                  })}
                </div>
                {presetHint ? <p className="mt-1.5 text-[11px] text-info/90">{presetHint}</p> : null}
              </div>

              <div className="space-y-1">
                <label htmlFor="llm-base-url" className="block text-[12px] font-medium text-ink">
                  API Base URL
                </label>
                <input
                  ref={firstInputRef}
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

              <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_120px]">
                <div className="space-y-1">
                  <label htmlFor="llm-model" className="block text-[12px] font-medium text-ink">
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
                  <label htmlFor="llm-timeout" className="block text-[12px] font-medium text-ink">
                    超时（秒）
                  </label>
                  <input
                    id="llm-timeout"
                    type="number"
                    min={MIN_TIMEOUT_SECONDS}
                    max={MAX_TIMEOUT_SECONDS}
                    step={1}
                    value={timeout}
                    onChange={(event) => setTimeoutValue(event.target.value)}
                    className="field mono text-[12px]"
                  />
                </div>
              </div>
              <p className="-mt-2 text-[11px] text-ink-faint">
                流式读取单次分片超时上限（{MIN_TIMEOUT_SECONDS}–{MAX_TIMEOUT_SECONDS} 秒），完整研判或推理模型建议 60–120 秒
              </p>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor="llm-api-key" className="block text-[12px] font-medium text-ink">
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
                      className="h-3.5 w-3.5 rounded border-line bg-canvas accent-security-critical"
                    />
                    <Trash2 className="h-3 w-3 text-fg-critical/80" aria-hidden="true" />
                    <span>清除已保存密钥（切回离线模板兜底）</span>
                  </label>
                ) : null}
              </div>

              {testResult ? (
                <div
                  role="status"
                  aria-live="polite"
                  className={cx(
                    'flex items-start gap-2 rounded-md border px-3 py-2 text-[12px] leading-relaxed',
                    testResult.ok
                      ? 'border-baseline/35 bg-baseline/10 text-fg-baseline'
                      : 'border-security-critical/35 bg-security-critical/10 text-fg-critical',
                  )}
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
                    {testResult.ok && hasUnsavedChanges ? (
                      <p className="mt-1 text-[11px] text-fg-caution">
                        当前表单改动尚未保存，点击「保存配置」后研判生效。
                      </p>
                    ) : null}
                  </div>
                </div>
              ) : null}

              {saveNotice ? (
                <div
                  role="status"
                  aria-live="polite"
                  className={cx(
                    'flex items-start gap-2 rounded-md border px-3 py-2 text-[12px] leading-relaxed',
                    saveNotice.tone === 'ok'
                      ? 'border-baseline/35 bg-baseline/10 text-fg-baseline'
                      : 'border-security-critical/35 bg-security-critical/10 text-fg-critical',
                  )}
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
              <button type="submit" className="btn btn-primary" disabled={loading || saving}>
                {saving ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : null}
                {saving ? '保存中…' : '保存配置'}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
