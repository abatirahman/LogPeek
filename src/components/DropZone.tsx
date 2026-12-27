import { useRef, useState } from 'react';
import { formatCount } from '../core/format';
import { UploadIcon } from './Icons';

type DropZoneProps = {
  status: 'idle' | 'analyzing' | 'ready' | 'error';
  progress: { bytesRead: number; totalBytes: number; linesProcessed: number } | null;
  onFileSelect: (file: File) => void;
  onLoadSample: () => void;
  onCancel: () => void;
};

export function DropZone({
  status,
  progress,
  onFileSelect,
  onLoadSample,
  onCancel,
}: DropZoneProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  const handleFiles = (files: FileList | null) => {
    const file = files?.[0];
    if (file) {
      onFileSelect(file);
    }
  };

  const pct =
    progress && progress.totalBytes > 0
      ? Math.min(100, Math.round((progress.bytesRead / progress.totalBytes) * 100))
      : 0;

  return (
    <section aria-label="Log file input">
      <input
        ref={inputRef}
        type="file"
        accept=".log,.txt,text/plain"
        className="sr-only"
        aria-label="Choose access log file"
        onChange={(e) => {
          handleFiles(e.target.files);
          e.target.value = '';
        }}
      />

      {status === 'analyzing' ? (
        <div
          className="space-y-3 rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4"
          role="status"
          aria-live="polite"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-sm font-medium tabular-nums text-[var(--text)]">
              Analyzing log in browser worker... {pct}%
            </span>
            <span className="font-mono text-xs tabular-nums text-[var(--text-muted)]">
              {formatCount(progress?.linesProcessed ?? 0)} lines
            </span>
          </div>
          <div className="h-2 w-full overflow-hidden rounded-full bg-[var(--surface-muted)]">
            <div
              className="h-full bg-[var(--accent)] transition-all"
              style={{ width: `${pct}%` }}
            />
          </div>
          <div className="flex justify-end">
            <button
              type="button"
              onClick={onCancel}
              className="min-h-9 rounded-md border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-sm font-medium text-[var(--text)] hover:opacity-90"
            >
              Cancel
            </button>
          </div>
        </div>
      ) : status === 'ready' ? (
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            handleFiles(e.dataTransfer.files);
          }}
          className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border border-dashed px-4 py-3 transition-colors ${
            dragging
              ? 'border-[var(--accent)] bg-[var(--surface-muted)]'
              : 'border-[var(--border)] bg-[var(--surface)]'
          }`}
        >
          <div className="flex items-center gap-2 text-sm text-[var(--text-muted)]">
            <UploadIcon className="h-4 w-4 shrink-0" />
            <span>Drop another log file here, or select a new file.</span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => inputRef.current?.click()}
              className="min-h-9 rounded-md bg-[var(--accent)] px-3 py-2 text-sm font-semibold text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)]"
            >
              Select log file
            </button>
            <button
              type="button"
              onClick={onLoadSample}
              className="min-h-9 rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 py-2 text-sm font-medium text-[var(--text)] hover:bg-[var(--surface-muted)]"
            >
              Load sample log
            </button>
          </div>
        </div>
      ) : (
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            handleFiles(e.dataTransfer.files);
          }}
          className={`flex flex-col items-center justify-center gap-3 rounded-lg border-2 border-dashed px-4 py-6 text-center transition-colors ${
            dragging
              ? 'border-[var(--accent)] bg-[var(--surface-muted)]'
              : 'border-[var(--border)] bg-[var(--surface)]'
          }`}
        >
          <UploadIcon className="h-7 w-7 text-[var(--text-muted)]" />
          <div className="space-y-1">
            <p className="text-sm font-medium text-[var(--text)]">
              Drop an Nginx or Apache combined access log here
            </p>
            <p className="text-xs text-[var(--text-muted)]">
              Max 50 MB &middot; Processed locally in a Web Worker &middot; No data uploaded
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
            <button
              type="button"
              onClick={() => inputRef.current?.click()}
              className="min-h-9 rounded-md bg-[var(--accent)] px-4 py-2 text-sm font-semibold text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)]"
            >
              Select log file
            </button>
            <button
              type="button"
              onClick={onLoadSample}
              className="min-h-9 rounded-md border border-[var(--border)] bg-[var(--surface)] px-4 py-2 text-sm font-medium text-[var(--text)] hover:bg-[var(--surface-muted)]"
            >
              Load sample log
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
