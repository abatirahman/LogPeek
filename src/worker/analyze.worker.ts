import { MAX_FILE_SIZE_BYTES } from '../config/rules';
import { AnalyzeError, analyzeStream, analyzeText } from '../core/analyzer';
import type { WorkerRequest, WorkerResponse } from '../types/log';

let currentController: AbortController | null = null;

function post(msg: WorkerResponse) {
  self.postMessage(msg);
}

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const req = event.data;
  const { jobId } = req;

  if (req.type === 'cancel') {
    currentController?.abort();
    return;
  }

  currentController?.abort();
  const controller = new AbortController();
  currentController = controller;

  try {
    if (req.type === 'analyze-file') {
      const { file } = req;
      if (file.size > MAX_FILE_SIZE_BYTES) {
        const sizeMb = (file.size / (1024 * 1024)).toFixed(1);
        post({
          type: 'error',
          jobId,
          code: 'FILE_TOO_LARGE',
          message: `File "${file.name}" is ${sizeMb} MB, which exceeds the 50 MB limit.`,
        });
        return;
      }

      const result = await analyzeStream(file.stream(), file.name, file.size, {
        signal: controller.signal,
        onProgress: (progress) => {
          post({ type: 'progress', jobId, ...progress });
        },
      });
      post({ type: 'complete', jobId, result });
      return;
    }

    if (req.type === 'analyze-text') {
      const result = await analyzeText(req.text, req.name, {
        signal: controller.signal,
        onProgress: (progress) => {
          post({ type: 'progress', jobId, ...progress });
        },
      });
      post({ type: 'complete', jobId, result });
    }
  } catch (err) {
    if (err instanceof AnalyzeError) {
      post({ type: 'error', jobId, code: err.code, message: err.message });
    } else {
      post({
        type: 'error',
        jobId,
        code: 'UNKNOWN',
        message: err instanceof Error ? err.message : 'An unexpected error occurred.',
      });
    }
  } finally {
    if (currentController === controller) {
      currentController = null;
    }
  }
};
