import { ApiRequestError, getReportExportUrl } from '../api/client';
import type { ReportExportQuery } from '../types/api';

export function filenameFromDisposition(header: string | null, query: ReportExportQuery): string {
  if (header) {
    const utf8Match = /filename\*=UTF-8''([^;]+)/i.exec(header);
    if (utf8Match?.[1]) {
      try {
        return decodeURIComponent(utf8Match[1].trim());
      } catch {
        // 忽略非法编码继续匹配常规 filename
      }
    }
    const plainMatch = /filename="?([^";]+)"?/i.exec(header);
    if (plainMatch?.[1]) return plainMatch[1].trim();
  }
  const ext = query.format === 'markdown' ? 'md' : 'html';
  return `logsentinel-audit.${ext}`;
}

/**
 * 统一审计报告下载器：走 fetch 获取附件内容，支持加载态与明确的错误捕获。
 */
export async function downloadReport(query: ReportExportQuery): Promise<string> {
  const url = getReportExportUrl(query);
  let response: Response;
  try {
    response = await fetch(url, { cache: 'no-store' });
  } catch {
    throw new ApiRequestError(0, '无法连接后端服务导出审计报告');
  }

  if (!response.ok) {
    let detail = `报告导出失败（HTTP ${response.status}）`;
    try {
      const body = (await response.json()) as { detail?: unknown };
      if (typeof body.detail === 'string' && body.detail.trim()) detail = body.detail;
    } catch {
      // 保留状态码提示
    }
    throw new ApiRequestError(response.status, detail);
  }

  const blob = await response.blob();
  const filename = filenameFromDisposition(response.headers.get('Content-Disposition'), query);
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = filename;
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  return filename;
}
