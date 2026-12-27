import { useEffect, useMemo, useRef, useState } from 'react';
import { DropZone } from './components/DropZone';
import { EmptyState } from './components/EmptyState';
import { ExportPanel } from './components/ExportPanel';
import { FindingsList } from './components/FindingsList';
import { Header } from './components/Header';
import { NginxRulesPanel } from './components/NginxRulesPanel';
import { SummaryCards } from './components/SummaryCards';
import { TopOffendingIps } from './components/TopOffendingIps';
import { TrafficTimeline } from './components/TrafficTimeline';
import { generateNginxDenyRules, getRuleCandidates } from './core/rulesExport';
import { SAMPLE_LOG } from './data/sampleLog';
import type { AnalysisResult, WorkerResponse } from './types/log';

type AppStatus = 'idle' | 'analyzing' | 'ready' | 'error';

export default function App() {
  const [theme, setTheme] = useState<'light' | 'dark'>('light');
  const [status, setStatus] = useState<AppStatus>('idle');
  const [progress, setProgress] = useState<{
    bytesRead: number;
    totalBytes: number;
    linesProcessed: number;
  } | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [selectedIps, setSelectedIps] = useState<Set<string>>(() => new Set());

  const workerRef = useRef<Worker | null>(null);
  const activeJobIdRef = useRef<string | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  useEffect(() => {
    return () => {
      workerRef.current?.terminate();
      workerRef.current = null;
    };
  }, []);

  const ensureWorker = (): Worker => {
    if (workerRef.current) return workerRef.current;

    const worker = new Worker(new URL('./worker/analyze.worker.ts', import.meta.url), {
      type: 'module',
    });

    worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
      const msg = event.data;
      if (msg.jobId !== activeJobIdRef.current) {
        return;
      }

      if (msg.type === 'progress') {
        setProgress({
          bytesRead: msg.bytesRead,
          totalBytes: msg.totalBytes,
          linesProcessed: msg.linesProcessed,
        });
      } else if (msg.type === 'complete') {
        activeJobIdRef.current = null;
        setResult(msg.result);
        setSelectedIps(new Set());
        setProgress(null);
        setStatus('ready');
      } else if (msg.type === 'error') {
        activeJobIdRef.current = null;
        setProgress(null);
        if (msg.code === 'CANCELLED') {
          setStatus(result ? 'ready' : 'idle');
        } else {
          setErrorMessage(msg.message);
          setStatus('error');
        }
      }
    };

    const failWorker = () => {
      activeJobIdRef.current = null;
      workerRef.current?.terminate();
      workerRef.current = null;
      setProgress(null);
      setErrorMessage('Worker failed while analyzing the log file.');
      setStatus('error');
    };

    worker.onerror = failWorker;
    worker.onmessageerror = failWorker;

    workerRef.current = worker;
    return worker;
  };

  const startJob = (): { worker: Worker; jobId: string } | null => {
    const jobId =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `${Date.now()}-${Math.random()}`;
    activeJobIdRef.current = jobId;
    setErrorMessage(null);
    setProgress({ bytesRead: 0, totalBytes: 1, linesProcessed: 0 });
    setStatus('analyzing');

    try {
      return { worker: ensureWorker(), jobId };
    } catch {
      activeJobIdRef.current = null;
      setProgress(null);
      setErrorMessage('Worker failed to start in this browser.');
      setStatus('error');
      return null;
    }
  };

  const handleFileSelect = (file: File) => {
    const job = startJob();
    if (!job) return;
    job.worker.postMessage({ type: 'analyze-file', jobId: job.jobId, file });
  };

  const handleLoadSample = () => {
    const job = startJob();
    if (!job) return;
    job.worker.postMessage({
      type: 'analyze-text',
      jobId: job.jobId,
      text: SAMPLE_LOG,
      name: 'sample-access.log',
    });
  };

  const handleCancel = () => {
    activeJobIdRef.current = null;
    workerRef.current?.terminate();
    workerRef.current = null;
    setProgress(null);
    setStatus(result ? 'ready' : 'idle');
  };

  const { candidates, excludedPrivateCount } = useMemo(
    () => getRuleCandidates(result?.findings ?? []),
    [result],
  );

  const rulesText = useMemo(
    () => generateNginxDenyRules(candidates, selectedIps),
    [candidates, selectedIps],
  );

  const handleToggleIp = (ip: string) => {
    setSelectedIps((prev) => {
      const next = new Set(prev);
      if (next.has(ip)) {
        next.delete(ip);
      } else {
        next.add(ip);
      }
      return next;
    });
  };

  return (
    <div className="min-h-screen bg-[var(--bg)] text-[var(--text)]">
      <Header
        theme={theme}
        onToggleTheme={() => setTheme((prev) => (prev === 'light' ? 'dark' : 'light'))}
      />

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-6 sm:px-6">
        <DropZone
          status={status}
          progress={progress}
          onFileSelect={handleFileSelect}
          onLoadSample={handleLoadSample}
          onCancel={handleCancel}
        />

        {status === 'error' && errorMessage && (
          <div
            role="alert"
            className="rounded-lg border border-[var(--sev-high-border)] bg-[var(--sev-high-bg)] p-4 text-sm text-[var(--sev-high-fg)]"
          >
            {errorMessage}
          </div>
        )}

        {status !== 'analyzing' && !result && <EmptyState />}

        {status === 'ready' && result && (
          <div className="space-y-4">
            <SummaryCards result={result} />
            <FindingsList findings={result.findings} />
            <TopOffendingIps ips={result.topOffendingIps} />
            <TrafficTimeline buckets={result.timeline} />
            <NginxRulesPanel
              candidates={candidates}
              excludedPrivateCount={excludedPrivateCount}
              selectedIps={selectedIps}
              onToggleIp={handleToggleIp}
              onSelectAll={() => setSelectedIps(new Set(candidates.map((c) => c.ip)))}
              onClearAll={() => setSelectedIps(new Set())}
              rulesText={rulesText}
            />
            <ExportPanel result={result} rulesText={rulesText} />
          </div>
        )}
      </main>
    </div>
  );
}
