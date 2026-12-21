import { useEffect, useId, useRef, type ReactNode } from 'react';

interface BatchDialogProps {
  title: string;
  busy: boolean;
  onCancel: () => void;
  children: ReactNode;
  actions: ReactNode;
  returnFocus?: HTMLElement | null;
}

export function BatchDialog({ title, busy, onCancel, children, actions, returnFocus }: BatchDialogProps) {
  const titleId = useId();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);

  // 使用原生模态层限制 Tab 范围，并在预检按钮曾被禁用时显式归还焦点。
  useEffect(() => {
    const dialog = dialogRef.current!;
    const overflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const opener = returnFocus ?? document.activeElement;
    dialog.showModal();
    cancelRef.current?.focus();
    return () => {
      dialog.close();
      document.body.style.overflow = overflow;
      if (opener instanceof HTMLElement) opener.focus();
    };
  }, [returnFocus]);

  return (
    <dialog
      ref={dialogRef}
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      aria-busy={busy}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 dark:bg-black/50 dark:backdrop-blur-md p-3 sm:p-4 m-0 h-full max-h-none w-full max-w-none text-ink backdrop:bg-transparent"
      onCancel={(event) => {
        event.preventDefault();
        if (!busy) onCancel();
      }}
      onClick={(event) => {
        if (!busy && event.target === event.currentTarget) onCancel();
      }}
    >
      <div className="glass-overlay panel max-h-[92vh] w-full max-w-[440px] overflow-y-auto border-line-strong bg-surface-raised">
        <div className="panel-head items-center bg-surface">
          <h2 id={titleId} className="display-title panel-title">{title}</h2>
        </div>
        <div className="space-y-3 px-5 py-4 text-[13px] leading-relaxed [overflow-wrap:anywhere]">
          {children}
          <div className="flex flex-wrap justify-end gap-2 border-t border-line pt-3">
            <button ref={cancelRef} type="button" className="btn" disabled={busy} onClick={onCancel}>
              取消
            </button>
            {actions}
          </div>
        </div>
      </div>
    </dialog>
  );
}
