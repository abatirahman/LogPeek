export type LogEntry = {
  line: number;
  ip: string;
  time: number;
  method: string;
  path: string;
  status: number;
  bytes: number;
  referer: string;
  userAgent: string;
  raw: string;
};

export type FindingRule = 'brute-force' | 'sensitive-path' | 'scanner';

export type Severity = 'low' | 'medium' | 'high';

export type Finding = {
  rule: FindingRule;
  ip: string;
  severity: Severity;
  firstSeen: number;
  lastSeen: number;
  count: number;
  evidence: LogEntry[];
  mitre: string;
};

export type TrafficBucket = {
  startTime: number;
  endTime: number;
  totalRequests: number;
  error4xx5xx: number;
  findingEvents: number;
};

export type OffendingIpSummary = {
  ip: string;
  totalRequests: number;
  findingCount: number;
  highestSeverity: Severity;
  rules: FindingRule[];
};

export type AnalysisResult = {
  fileName: string;
  totalLines: number;
  parsedLines: number;
  malformedLines: number;
  uniqueIps: number;
  firstSeen: number | null;
  lastSeen: number | null;
  findings: Finding[];
  topOffendingIps: OffendingIpSummary[];
  timeline: TrafficBucket[];
};

export type WorkerErrorCode =
  | 'FILE_TOO_LARGE'
  | 'EMPTY_FILE'
  | 'WRONG_FORMAT'
  | 'CANCELLED'
  | 'UNKNOWN';

export type WorkerRequest =
  | { type: 'analyze-file'; jobId: string; file: File }
  | { type: 'analyze-text'; jobId: string; text: string; name: string }
  | { type: 'cancel'; jobId: string };

export type WorkerResponse =
  | { type: 'progress'; jobId: string; bytesRead: number; totalBytes: number; linesProcessed: number }
  | { type: 'complete'; jobId: string; result: AnalysisResult }
  | { type: 'error'; jobId: string; code: WorkerErrorCode; message: string };
