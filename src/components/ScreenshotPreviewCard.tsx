import { useState, useEffect } from 'react';
import { ScreenshotClientState } from '../types/screenshot';

interface ScreenshotPreviewCardProps {
  targetUrl: string;
}

export function ScreenshotPreviewCard({ targetUrl }: ScreenshotPreviewCardProps) {
  const [state, setState] = useState<ScreenshotClientState>({
    status: 'idle',
    data: null,
  });
  const [isModalOpen, setIsModalOpen] = useState(false);

  // Reset preview when inspected URL changes
  useEffect(() => {
    setState({ status: 'idle', data: null });
    setIsModalOpen(false);
  }, [targetUrl]);

  const handleCapture = async () => {
    setState({ status: 'loading', data: null });

    try {
      const response = await fetch('/api/screenshot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: targetUrl }),
      });

      const body = await response.json();

      if (response.ok && body.status === 'success') {
        setState({ status: 'success', data: body });
      } else {
        setState({
          status: body.status || 'error',
          data: body,
          errorMessage: body.error || 'Failed to capture visual preview.',
        });
      }
    } catch (_err) {
      setState({
        status: 'error',
        data: null,
        errorMessage: 'Unable to connect to visual preview service.',
      });
    }
  };

  return (
    <article
      aria-labelledby="sandbox-preview-heading"
      className="bg-light-surface-container-low dark:bg-dark-surface-container-low border border-light-outline-variant dark:border-dark-outline-variant rounded p-gutter-lg flex flex-col gap-gutter-md transition-colors duration-surface-enter"
    >
      <header className="flex items-center justify-between border-b border-light-outline-variant dark:border-dark-outline-variant pb-gutter-sm">
        <div>
          <h3
            id="sandbox-preview-heading"
            className="font-title text-title-sm text-light-on-surface dark:text-dark-on-surface"
          >
            Sandboxed Page Preview
          </h3>
          <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
            Headless capture · JS isolated
          </p>
        </div>
        <span className="material-symbols-outlined text-[18px] text-light-primary dark:text-dark-primary" aria-hidden="true">
          screenshot_monitor
        </span>
      </header>

      {/* Idle State */}
      {state.status === 'idle' && (
        <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-lg flex flex-col items-center justify-center text-center gap-gutter-sm">
          <span
            className="material-symbols-outlined text-[28px] text-light-secondary dark:text-warning"
            aria-hidden="true"
          >
            visibility_off
          </span>
          <p className="font-body text-body-sm text-light-on-surface dark:text-dark-on-surface">
            Capture an isolated remote render without executing page scripts on your device.
          </p>
          <button
            type="button"
            onClick={handleCapture}
            className="mt-gutter-xs inline-flex items-center justify-center gap-gutter-xs px-gutter-md py-gutter-sm rounded bg-light-surface-container-high dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary transition-colors transition-transform duration-state-change active:scale-[0.98] cursor-pointer"
          >
            <span className="material-symbols-outlined text-[16px] text-light-primary dark:text-dark-primary" aria-hidden="true">
              photo_camera
            </span>
            <span>Capture Visual Preview</span>
          </button>
          <span className="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
            Sent to remote sandbox on click only
          </span>
        </div>
      )}

      {/* Loading State */}
      {state.status === 'loading' && (
        <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-lg flex flex-col items-center justify-center text-center gap-gutter-sm">
          <span
            className="material-symbols-outlined text-[24px] text-light-primary dark:text-dark-primary animate-spin"
            aria-hidden="true"
          >
            sync
          </span>
          <p className="font-body text-body-sm text-light-on-surface dark:text-dark-on-surface">
            Rendering isolated capture (up to 8s)...
          </p>
        </div>
      )}

      {/* Success State */}
      {state.status === 'success' && state.data?.imageDataUri && (
        <div className="flex flex-col gap-gutter-sm">
          <div className="relative rounded-sm overflow-hidden border border-light-outline-variant dark:border-dark-outline-variant bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest">
            <img
              src={state.data.imageDataUri}
              alt={`Isolated preview of ${targetUrl}`}
              referrerPolicy="no-referrer"
              className="w-full max-h-[260px] object-cover object-top select-none"
              loading="lazy"
            />
            <button
              type="button"
              onClick={() => setIsModalOpen(true)}
              aria-label="Expand preview"
              className="absolute bottom-2 right-2 inline-flex items-center gap-1 px-gutter-sm py-gutter-xs rounded-sm bg-dark-surface-container-lowest/90 text-dark-on-surface border border-dark-outline-variant font-label text-label-sm hover:border-dark-primary transition-colors cursor-pointer"
            >
              <span className="material-symbols-outlined text-[14px]" aria-hidden="true">open_in_full</span>
              <span>Expand</span>
            </button>
          </div>
          <div className="flex items-center justify-between gap-gutter-sm font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant tabular-nums">
            <span>
              {state.data.viewport?.width || 1280}×{state.data.viewport?.height || 720}
            </span>
            <button
              type="button"
              onClick={handleCapture}
              className="inline-flex items-center gap-1 font-label text-label-sm text-light-primary dark:text-dark-primary hover:underline cursor-pointer"
            >
              <span className="material-symbols-outlined text-[14px]" aria-hidden="true">refresh</span>
              <span>Refresh</span>
            </button>
          </div>
        </div>
      )}

      {/* Error or Blocked State */}
      {(state.status === 'error' || state.status === 'timeout' || state.status === 'blocked_special_use') && (
        <div className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-error dark:border-danger rounded-sm p-gutter-md flex flex-col gap-gutter-sm text-center">
          <div className="flex items-center justify-center gap-gutter-xs font-label text-label-lg text-light-error dark:text-danger">
            <span className="material-symbols-outlined text-[18px]" aria-hidden="true">error</span>
            <span>
              {state.status === 'blocked_special_use'
                ? 'Destination Blocked'
                : state.status === 'timeout'
                ? 'Snapshot Timed Out'
                : 'Preview Unavailable'}
            </span>
          </div>
          <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
            {state.errorMessage || state.data?.error || 'The webpage could not be captured.'}
          </p>
          {state.status !== 'blocked_special_use' && (
            <button
              type="button"
              onClick={handleCapture}
              className="self-center inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-xs rounded-sm bg-light-surface-container-high dark:bg-dark-surface-container-high border border-light-outline-variant dark:border-dark-outline-variant font-label text-label-sm text-light-on-surface dark:text-dark-on-surface hover:border-light-primary dark:hover:border-dark-primary cursor-pointer"
            >
              <span>Try Again</span>
            </button>
          )}
        </div>
      )}

      {/* Expanded Modal */}
      {isModalOpen && state.data?.imageDataUri && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Expanded visual preview"
          className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-gutter-lg"
        >
          <div className="relative max-w-5xl w-full max-h-[90vh] bg-light-surface-container-lowest dark:bg-dark-surface-container-low border border-light-outline-variant dark:border-dark-outline-variant rounded flex flex-col overflow-hidden">
            <div className="flex items-center justify-between gap-gutter-md p-gutter-md border-b border-light-outline-variant dark:border-dark-outline-variant">
              <div className="font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface truncate">
                {targetUrl}
              </div>
              <button
                type="button"
                onClick={() => setIsModalOpen(false)}
                className="p-gutter-xs rounded-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface cursor-pointer"
                aria-label="Close modal"
              >
                <span className="material-symbols-outlined text-[20px]" aria-hidden="true">close</span>
              </button>
            </div>
            <div className="flex-1 overflow-auto p-gutter-lg bg-light-surface dark:bg-dark-surface flex justify-center items-start">
              <img
                src={state.data.imageDataUri}
                alt={`Expanded preview of ${targetUrl}`}
                referrerPolicy="no-referrer"
                className="max-w-full h-auto rounded-sm select-none"
              />
            </div>
          </div>
        </div>
      )}
    </article>
  );
}
