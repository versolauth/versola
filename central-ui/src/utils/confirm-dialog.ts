export type ConfirmDialogOptions = {
  title: string;
  message?: string;
  messagePrefix?: string;
  messageSubject?: string;
  messageSuffix?: string;
  confirmLabel?: string;
  cancelLabel?: string;
  /** A statement the operator ticks before the confirm button works: for what the action destroys beyond what the message says plainly. */
  acknowledgement?: string;
};

const ACTIVE_DIALOG_ATTR = 'data-versola-confirm-dialog';

export function confirmDestructiveAction(options: ConfirmDialogOptions): Promise<boolean> {
  document.querySelector(`[${ACTIVE_DIALOG_ATTR}]`)?.remove();

  return new Promise(resolve => {
    const previousActive = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const previousOverflow = document.body.style.overflow;

    const overlay = document.createElement('div');
    overlay.setAttribute(ACTIVE_DIALOG_ATTR, 'true');
    overlay.tabIndex = -1;
    overlay.style.position = 'fixed';
    overlay.style.inset = '0';
    overlay.style.zIndex = 'var(--z-modal)';

    const shadow = overlay.attachShadow({ mode: 'open' });
    shadow.innerHTML = `
      <style>
        :host { all: initial; }
        .backdrop {
          position: fixed;
          inset: 0;
          display: flex;
          align-items: center;
          justify-content: center;
          padding: 1.5rem;
          background: var(--backdrop);
          backdrop-filter: blur(4px);
          font-family: var(--font-family, system-ui, sans-serif);
        }
        .dialog {
          width: min(100%, 28rem);
          background: var(--surface);
          border: 1px solid var(--border-default);
          border-radius: var(--radius-lg, 1.25rem);
          box-shadow: var(--shadow-card);
          color: var(--text-primary);
          padding: 1.25rem;
        }
        .title { margin: 0 0 0.75rem; font-size: 1.1rem; font-weight: 700; }
        .message { margin: 0; color: var(--text-secondary); line-height: 1.55; }
        .message-subject {
          color: var(--accent);
          font-family: var(--font-mono, ui-monospace, monospace);
          font-weight: 600;
          word-break: break-word;
        }
        .actions {
          display: flex;
          justify-content: flex-end;
          gap: 0.75rem;
          margin-top: 1.25rem;
        }
        button {
          display: inline-flex;
          align-items: center;
          justify-content: center;
          gap: 0.5rem;
          flex: 1 1 0;
          min-width: 0;
          border-radius: var(--radius-md, 0.75rem);
          border: 1.5px solid var(--border-input);
          padding: 0.625rem 1rem;
          font: inherit;
          font-size: 0.875rem;
          font-weight: 600;
          line-height: 1.25;
          cursor: pointer;
          transition: background-color 120ms ease, transform 120ms ease, border-color 120ms ease, color 120ms ease, box-shadow 120ms ease;
        }
        button:hover { transform: translateY(-1px); }
        button:focus-visible {
          outline: 2px solid var(--focus-ring);
          outline-offset: 2px;
        }
        .ack {
          display: flex;
          align-items: flex-start;
          gap: 0.625rem;
          margin-top: 1rem;
          font-size: 0.875rem;
          line-height: 1.45;
          color: var(--text-primary);
          cursor: pointer;
        }
        .ack input { flex: none; width: 1.125rem; height: 1.125rem; margin: 0.125rem 0 0; accent-color: var(--accent); }
        .ack input:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: 2px; }
        button:disabled {
          background: var(--surface-inset);
          border-color: var(--border-default);
          color: var(--text-muted);
          cursor: not-allowed;
          transform: none;
        }
        .cancel {
          background: transparent;
          border-color: var(--border-input);
          color: var(--text-primary);
        }
        .cancel:hover {
          border-color: var(--text-primary);
        }
        .confirm {
          background: var(--danger-subtle);
          border-color: var(--danger-border);
          color: var(--danger-text);
        }
        .confirm:hover {
          background: var(--danger-subtle);
          border-color: var(--danger);
          color: var(--danger-text);
        }
        @media (max-width: 520px) {
          .actions {
            flex-direction: column;
          }
        }
      </style>
      <div class="backdrop">
        <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="confirm-title" aria-describedby="confirm-message">
          <h2 id="confirm-title" class="title"></h2>
          <p id="confirm-message" class="message"></p>
          <div class="ack-slot"></div>
          <div class="actions">
            <button type="button" class="cancel"></button>
            <button type="button" class="confirm"></button>
          </div>
        </div>
      </div>
    `;

    const title = shadow.getElementById('confirm-title') as HTMLHeadingElement;
    const message = shadow.getElementById('confirm-message') as HTMLParagraphElement;
    const cancelButton = shadow.querySelector('.cancel') as HTMLButtonElement;
    const confirmButton = shadow.querySelector('.confirm') as HTMLButtonElement;
    const backdrop = shadow.querySelector('.backdrop') as HTMLDivElement;
    const dialog = shadow.querySelector('.dialog') as HTMLDivElement;

    title.textContent = options.title;
    if (options.messageSubject) {
      message.replaceChildren(
        document.createTextNode(options.messagePrefix ?? ''),
        Object.assign(document.createElement('span'), {
          className: 'message-subject',
          textContent: options.messageSubject,
        }),
        document.createTextNode(options.messageSuffix ?? ''),
      );
    } else {
      message.textContent = options.message ?? '';
    }
    cancelButton.textContent = options.cancelLabel ?? 'Cancel';
    confirmButton.textContent = options.confirmLabel ?? 'Delete';
    if (options.acknowledgement) {
      const ack = document.createElement('label');
      ack.className = 'ack';
      const box = document.createElement('input');
      box.type = 'checkbox';
      ack.append(box, Object.assign(document.createElement('span'), { textContent: options.acknowledgement }));
      (shadow.querySelector('.ack-slot') as HTMLDivElement).append(ack);
      confirmButton.disabled = true;
      box.addEventListener('change', () => { confirmButton.disabled = !box.checked; });
    }

    const cleanup = (confirmed: boolean) => {
      document.removeEventListener('keydown', onKeydown);
      document.body.style.overflow = previousOverflow;
      overlay.remove();
      previousActive?.focus();
      resolve(confirmed);
    };

    const onKeydown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return;
      // Taken: the side panel under the dialog closes on an Escape nobody took, and this one is the dialog's.
      event.preventDefault();
      cleanup(false);
    };

    backdrop.addEventListener('click', event => {
      const target = event.composedPath()[0];
      if (target instanceof Node && dialog.contains(target)) return;
      cleanup(false);
    });
    cancelButton.addEventListener('click', () => cleanup(false));
    confirmButton.addEventListener('click', () => cleanup(true));
    document.addEventListener('keydown', onKeydown);
    document.body.style.overflow = 'hidden';
    document.body.appendChild(overlay);
    cancelButton.focus();
  });
}
