'use client';

import { useEffect } from 'react';

/**
 * Small, page-agnostic motion hooks. It never changes behaviour or data:
 * - marks <html data-ax-dragging> while files are dragged over the window, and
 *   data-ax-dragover on the file input under the pointer, so drop zones can light up;
 * - flashes a button once (data-ax-flash) when its label changes right after a click,
 *   which is how pages confirm "Copied" and similar one-shot actions.
 * Default drag and drop handling is left alone, so native file inputs still accept drops.
 */
export default function MotionBridge() {
  useEffect(() => {
    const root = document.documentElement;
    let depth = 0;
    let target: HTMLInputElement | null = null;

    const hasFiles = (event: DragEvent) => Array.from(event.dataTransfer?.types ?? []).includes('Files');
    const setTarget = (next: HTMLInputElement | null) => {
      if (target === next) return;
      target?.removeAttribute('data-ax-dragover');
      target = next;
      target?.setAttribute('data-ax-dragover', '');
    };
    const clear = () => { depth = 0; root.removeAttribute('data-ax-dragging'); setTarget(null); };

    const onEnter = (event: DragEvent) => {
      if (!hasFiles(event)) return;
      depth += 1;
      root.setAttribute('data-ax-dragging', '');
    };
    const onOver = (event: DragEvent) => {
      if (!hasFiles(event)) return;
      const el = event.target instanceof Element ? event.target.closest('input[type="file"]') : null;
      setTarget(el instanceof HTMLInputElement && !el.disabled ? el : null);
    };
    const onLeave = (event: DragEvent) => {
      if (!hasFiles(event)) return;
      depth = Math.max(0, depth - 1);
      if (depth === 0) clear();
    };

    const watching = new WeakSet<Element>();
    const onClick = (event: MouseEvent) => {
      const button = event.target instanceof Element ? event.target.closest('button') : null;
      if (!button || watching.has(button)) return;
      const before = button.textContent;
      watching.add(button);
      const observer = new MutationObserver(() => {
        if (button.textContent === before) return;
        observer.disconnect();
        watching.delete(button);
        button.removeAttribute('data-ax-flash');
        void button.offsetWidth;
        button.setAttribute('data-ax-flash', '');
        window.setTimeout(() => button.removeAttribute('data-ax-flash'), 400);
      });
      observer.observe(button, { childList: true, characterData: true, subtree: true });
      window.setTimeout(() => { observer.disconnect(); watching.delete(button); }, 1500);
    };

    window.addEventListener('dragenter', onEnter);
    window.addEventListener('dragover', onOver);
    window.addEventListener('dragleave', onLeave);
    window.addEventListener('drop', clear);
    window.addEventListener('dragend', clear);
    document.addEventListener('click', onClick);
    return () => {
      window.removeEventListener('dragenter', onEnter);
      window.removeEventListener('dragover', onOver);
      window.removeEventListener('dragleave', onLeave);
      window.removeEventListener('drop', clear);
      window.removeEventListener('dragend', clear);
      document.removeEventListener('click', onClick);
      clear();
    };
  }, []);
  return null;
}
