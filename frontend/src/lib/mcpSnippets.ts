const TOKEN_PLACEHOLDER = '<YOUR_MCP_TOKEN>';

function resolveToken(hasToken: boolean, tokenPreview?: string | null): string | null {
  if (!hasToken && !tokenPreview) return null;
  const clean = (tokenPreview ?? '').trim();
  return clean || TOKEN_PLACEHOLDER;
}

export function buildStreamableHttpJson(
  endpointUrl: string,
  hasToken: boolean,
  tokenPreview?: string | null,
): string {
  const token = resolveToken(hasToken, tokenPreview);
  const entry: Record<string, unknown> = {
    type: 'http',
    url: endpointUrl,
  };
  if (token) {
    entry.headers = {
      Authorization: `Bearer ${token}`,
    };
  }
  return JSON.stringify(
    {
      mcpServers: {
        logsentinel: entry,
      },
    },
    null,
    2,
  );
}

export function buildClaudeCodeCommand(
  endpointUrl: string,
  hasToken: boolean,
  tokenPreview?: string | null,
): string {
  const token = resolveToken(hasToken, tokenPreview);
  if (!token) {
    return `claude mcp add --transport http logsentinel ${endpointUrl}`;
  }
  return [
    `claude mcp add --transport http logsentinel ${endpointUrl} \\`,
    `  --header "Authorization: Bearer ${token}"`,
  ].join('\n');
}

export function buildCodexConfigToml(
  endpointUrl: string,
  hasToken: boolean,
  tokenPreview?: string | null,
): string {
  const token = resolveToken(hasToken, tokenPreview);
  const lines = [
    '[mcp_servers.logsentinel]',
    `url = "${endpointUrl}"`,
  ];
  if (token) {
    lines.push('http_headers = { Authorization = "Bearer ' + token + '" }');
  }
  return lines.join('\n');
}

export function buildStdioJson(stdioCommand: string): string {
  return JSON.stringify(
    {
      mcpServers: {
        logsentinel: {
          command: stdioCommand || 'logsentinel-mcp',
          args: [],
        },
      },
    },
    null,
    2,
  );
}
