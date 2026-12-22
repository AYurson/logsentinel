import { useCallback, useEffect, useMemo, useState } from 'react';
import { CheckCircle2, KeyRound, Loader2, Plug, Power, RefreshCw, Trash2 } from 'lucide-react';
import {
  getMcpConfig,
  rotateMcpToken,
  testMcpConnection,
  updateMcpConfig,
} from '../api/client';
import { CopyButton } from '../components/ui/CopyButton';
import { Segmented } from '../components/ui/Segmented';
import { cx, describeError } from '../lib/format';
import {
  buildClaudeCodeCommand,
  buildCodexConfigToml,
  buildStdioJson,
  buildStreamableHttpJson,
} from '../lib/mcpSnippets';
import type { McpConfigTestResult, McpConfigView } from '../types/api';

type SnippetTab = 'json' | 'claude' | 'codex' | 'stdio';
type CapabilityTab = 'tools' | 'resources' | 'prompts';

const SNIPPET_OPTIONS: readonly { value: SnippetTab; label: string }[] = [
  { value: 'json', label: '通用 JSON' },
  { value: 'claude', label: 'Claude Code' },
  { value: 'codex', label: 'Codex' },
  { value: 'stdio', label: 'Stdio' },
];

const CAPABILITY_OPTIONS: readonly { value: CapabilityTab; label: string }[] = [
  { value: 'tools', label: '工具' },
  { value: 'resources', label: '资源' },
  { value: 'prompts', label: '提示词' },
];

export function McpConnectPage() {
  const [config, setConfig] = useState<McpConfigView | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<McpConfigTestResult | null>(null);
  const [newPlainToken, setNewPlainToken] = useState<string | null>(null);
  const [snippetTab, setSnippetTab] = useState<SnippetTab>('json');
  const [capabilityTab, setCapabilityTab] = useState<CapabilityTab>('tools');

  const loadConfig = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const view = await getMcpConfig(signal);
      setConfig(view);
    } catch (cause) {
      if (signal?.aborted) return;
      setError(describeError(cause, '读取 MCP 配置失败'));
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadConfig(controller.signal);
    return () => controller.abort();
  }, [loadConfig]);

  const endpointUrl = useMemo(() => {
    const path = config?.endpoint_path || '/mcp';
    if (typeof window !== 'undefined' && window.location?.origin) {
      return `${window.location.origin}${path}`;
    }
    return `http://127.0.0.1:8000${path}`;
  }, [config?.endpoint_path]);

  const snippetText = useMemo(() => {
    const hasToken = Boolean(config?.has_auth_token);
    switch (snippetTab) {
      case 'claude':
        return buildClaudeCodeCommand(endpointUrl, hasToken, newPlainToken);
      case 'codex':
        return buildCodexConfigToml(endpointUrl, hasToken, newPlainToken);
      case 'stdio':
        return buildStdioJson(config?.stdio_command || 'logsentinel-mcp');
      default:
        return buildStreamableHttpJson(endpointUrl, hasToken, newPlainToken);
    }
  }, [config?.has_auth_token, config?.stdio_command, endpointUrl, newPlainToken, snippetTab]);

  const handleToggleEnabled = async () => {
    if (!config || busy) return;
    setBusy(true);
    setError(null);
    try {
      const updated = await updateMcpConfig({ enabled: !config.enabled });
      setConfig(updated);
      setTestResult(null);
    } catch (cause) {
      setError(describeError(cause, '更新开关失败'));
    } finally {
      setBusy(false);
    }
  };

  const handleRotateToken = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const result = await rotateMcpToken();
      setConfig(result.config);
      setNewPlainToken(result.auth_token);
    } catch (cause) {
      setError(describeError(cause, '生成令牌失败'));
    } finally {
      setBusy(false);
    }
  };

  const handleClearToken = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const updated = await updateMcpConfig({ clear_auth_token: true });
      setConfig(updated);
      setNewPlainToken(null);
    } catch (cause) {
      setError(describeError(cause, '清除令牌失败'));
    } finally {
      setBusy(false);
    }
  };

  const handleTest = async () => {
    if (testing) return;
    setTesting(true);
    setError(null);
    try {
      const res = await testMcpConnection();
      setTestResult(res);
    } catch (cause) {
      setError(describeError(cause, 'MCP 握手测试失败'));
    } finally {
      setTesting(false);
    }
  };

  if (loading && !config) {
    return (
      <div className="panel px-4 py-10 text-center font-mono text-[12px] text-ink-faint" role="status">
        正在加载 MCP 配置…
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-6xl space-y-5 py-1">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <h2 className="display-title text-[20px] font-semibold tracking-tight text-ink">
            MCP 连接
          </h2>
          {config ? (
            <span
              className={cx(
                'badge-shell inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-medium leading-none',
                config.enabled
                  ? 'border-baseline/40 bg-baseline/10 text-fg-baseline'
                  : 'border-security-critical/40 bg-security-critical/10 text-fg-critical',
              )}
            >
              <span
                className={cx(
                  'h-1.5 w-1.5 rounded-full',
                  config.enabled ? 'bg-baseline' : 'bg-security-critical',
                )}
                aria-hidden="true"
              />
              {config.enabled ? '已启用' : '已停用'}
            </span>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="btn"
            onClick={() => void handleToggleEnabled()}
            disabled={!config || busy}
          >
            <Power className="h-3.5 w-3.5" aria-hidden="true" />
            {config?.enabled ? '停用' : '启用'}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void handleTest()}
            disabled={testing || !config}
          >
            {testing ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Plug className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            测试连接
          </button>
        </div>
      </div>

      {error ? (
        <p
          role="alert"
          className="rounded-lg border border-security-critical/35 bg-security-critical/10 px-4 py-3 text-[12px] text-fg-critical [overflow-wrap:anywhere]"
        >
          {error}
        </p>
      ) : null}

      {testResult ? (
        <div
          role="status"
          className={cx(
            'flex flex-wrap items-center gap-2 rounded-lg border px-4 py-3 text-[12px]',
            testResult.ok
              ? 'border-baseline/35 bg-baseline/10 text-fg-baseline'
              : 'border-caution/35 bg-caution/10 text-fg-caution',
          )}
        >
          <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span className="min-w-0 [overflow-wrap:anywhere]">{testResult.message}</span>
          <span className="mono ml-auto shrink-0 text-[11px] opacity-80">
            {testResult.protocol_version} · {testResult.latency_ms} ms
          </span>
        </div>
      ) : null}

      {config ? (
        <div className="grid gap-5 lg:grid-cols-12">
          <div className="min-w-0 space-y-5 lg:col-span-7">
            <section className="panel min-w-0">
              <div className="panel-head px-4 py-3">
                <h3 className="panel-title">接入地址与鉴权</h3>
                <span className="mono text-[11px] text-ink-faint">
                  MCP {config.protocol_version}
                </span>
              </div>

              <div className="divide-y divide-line">
                <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
                  <div className="min-w-0">
                    <div className="text-[11px] text-ink-faint">Streamable HTTP</div>
                    <div className="mono mt-0.5 text-[13px] text-ink [overflow-wrap:anywhere]">
                      {endpointUrl}
                    </div>
                  </div>
                  <CopyButton text={endpointUrl} label="复制地址" />
                </div>

                <div className="space-y-3 px-4 py-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-[11px] text-ink-faint">Bearer 令牌</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-2">
                        <span className="mono text-[12px] text-ink">
                          {config.has_auth_token ? config.auth_token_masked : '未设置（本机免密）'}
                        </span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        className="btn"
                        onClick={() => void handleRotateToken()}
                        disabled={busy}
                      >
                        {config.has_auth_token ? (
                          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                        ) : (
                          <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                        )}
                        {config.has_auth_token ? '轮换令牌' : '生成令牌'}
                      </button>
                      {config.has_auth_token ? (
                        <button
                          type="button"
                          className="btn"
                          onClick={() => void handleClearToken()}
                          disabled={busy}
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          清除令牌
                        </button>
                      ) : null}
                    </div>
                  </div>

                  {newPlainToken ? (
                    <div className="rounded-md border border-caution/40 bg-caution/10 px-3 py-2.5">
                      <div className="mb-1 flex flex-wrap items-center justify-between gap-2 text-[11px] text-fg-caution">
                        <span>新令牌仅显示本次，请立即保存</span>
                        <CopyButton text={newPlainToken} label="复制令牌" />
                      </div>
                      <div className="mono text-[12px] text-ink [overflow-wrap:anywhere]">
                        {newPlainToken}
                      </div>
                    </div>
                  ) : null}
                </div>
              </div>
            </section>

            <section className="panel min-w-0">
              <div className="panel-head flex-wrap gap-2 px-4 py-3">
                <Segmented<SnippetTab>
                  label="客户端配置格式"
                  compactLabelOnMobile
                  value={snippetTab}
                  onChange={setSnippetTab}
                  options={[...SNIPPET_OPTIONS]}
                />
                <CopyButton text={snippetText} label="复制配置" />
              </div>
              <div className="p-4">
                <pre className="code-block overflow-x-auto whitespace-pre-wrap [overflow-wrap:anywhere]">
                  {snippetText}
                </pre>
              </div>
            </section>
          </div>

          <section className="panel flex min-w-0 flex-col lg:col-span-5">
            <div className="panel-head flex-wrap gap-2 px-4 py-3">
              <Segmented<CapabilityTab>
                label="MCP 能力清单"
                compactLabelOnMobile
                value={capabilityTab}
                onChange={setCapabilityTab}
                options={[...CAPABILITY_OPTIONS]}
              />
              <span className="mono text-[11px] text-ink-faint">
                {capabilityTab === 'tools'
                  ? config.tools.length
                  : capabilityTab === 'resources'
                    ? config.resources.length
                    : config.prompts.length}
              </span>
            </div>

            <div className="divide-y divide-line">
              {capabilityTab === 'tools'
                ? config.tools.map((tool) => (
                    <div key={tool.name} className="space-y-1 px-4 py-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="mono text-[12px] font-medium text-ink [overflow-wrap:anywhere]">
                          {tool.name}
                        </span>
                        <span
                          className={cx(
                            'badge-shell rounded border px-1.5 py-0.5 text-[11px] leading-none',
                            tool.access === 'write'
                              ? 'border-caution/40 bg-caution/10 text-fg-caution'
                              : 'border-info/40 bg-info/10 text-fg-info',
                          )}
                        >
                          {tool.access === 'write' ? '写入' : '只读'}
                        </span>
                      </div>
                      <p className="text-[12px] leading-relaxed text-ink-muted">
                        {tool.description}
                      </p>
                    </div>
                  ))
                : null}

              {capabilityTab === 'resources'
                ? config.resources.map((resource) => (
                    <div key={resource.uri} className="space-y-1 px-4 py-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="mono text-[12px] font-medium text-ink [overflow-wrap:anywhere]">
                          {resource.uri}
                        </span>
                        <span className="chip">{resource.mime_type}</span>
                      </div>
                      <p className="text-[12px] leading-relaxed text-ink-muted">
                        {resource.description}
                      </p>
                    </div>
                  ))
                : null}

              {capabilityTab === 'prompts'
                ? config.prompts.map((prompt) => (
                    <div key={prompt.name} className="space-y-1 px-4 py-3">
                      <div className="mono text-[12px] font-medium text-ink [overflow-wrap:anywhere]">
                        {prompt.name}
                      </div>
                      <p className="text-[12px] leading-relaxed text-ink-muted">
                        {prompt.description}
                      </p>
                    </div>
                  ))
                : null}
            </div>
          </section>
        </div>
      ) : null}
    </div>
  );
}
