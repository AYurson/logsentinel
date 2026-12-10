import { useEffect, useState } from 'react';
import { AlertTriangle, Check, Copy } from 'lucide-react';
import { copyToClipboard } from '../../lib/format';

export interface CopyButtonProps {
  text: string;
  label?: string;
}

export function CopyButton({ text, label = '复制内容' }: CopyButtonProps) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');

  useEffect(() => {
    if (state === 'idle') return;
    const timer = window.setTimeout(() => setState('idle'), 1800);
    return () => window.clearTimeout(timer);
  }, [state]);

  const handleCopy = async () => {
    const ok = await copyToClipboard(text);
    setState(ok ? 'copied' : 'failed');
  };

  return (
    <button
      type="button"
      onClick={() => void handleCopy()}
      className="btn px-2 py-1"
      aria-label={label}
    >
      {state === 'copied' ? (
        <Check className="h-3 w-3 text-baseline" aria-hidden="true" />
      ) : state === 'failed' ? (
        <AlertTriangle className="h-3 w-3 text-caution" aria-hidden="true" />
      ) : (
        <Copy className="h-3 w-3" aria-hidden="true" />
      )}
      {state === 'copied' ? '已复制' : state === 'failed' ? '复制失败' : '复制'}
    </button>
  );
}
