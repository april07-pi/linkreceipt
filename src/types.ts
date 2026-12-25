export type Verdict = 'low' | 'suspicious' | 'high';

export type SignalSeverity = 'safe' | 'info' | 'warning' | 'danger';

export type SignatureType = 'blocklist' | 'allowlist' | 'keyword' | 'brand' | 'shortener';

export type SignatureSource = 'builtin' | 'user' | 'imported';

export interface SignatureEntry {
  id: string;
  type: SignatureType;
  value: string;
  label: string;
  category: string;
  source: SignatureSource;
  enabled: boolean;
  addedAt: number;
  note?: string;
}

export interface HeuristicSignal {
  id: string;
  title: string;
  explanation: string;
  severity: SignalSeverity;
  points: number;
  evidence?: string;
}

export interface UrlAnatomy {
  rawInput: string;
  extractedUrl: string;
  normalizedUrl: string;
  scheme: string;
  hasUserInfo: boolean;
  userInfo?: string;
  hostname: string;
  subdomain: string;
  registrableDomain: string;
  tld: string;
  port: string;
  path: string;
  query: string;
  fragment: string;
  homoglyphIndices: number[];
  isPunycode: boolean;
  isIpAddress: boolean;
  entropy: number;
}

export interface AnalysisResult {
  id: string;
  timestamp: number;
  verdict: Verdict;
  score: number;
  headline: string;
  summary: string;
  advice: string[];
  anatomy: UrlAnatomy;
  signals: HeuristicSignal[];
  matchedSignatures: SignatureEntry[];
  defangedUrl: string;
  durationMs: number;
  wasExtractedFromText: boolean;
  wasDefangedInput: boolean;
  nestedRedirect?: {
    param: string;
    targetUrl: string;
    verdict: Verdict;
    score: number;
    hostname: string;
  };
  otherUrlsFound: string[];
}

export interface HistoryItem {
  id: string;
  timestamp: number;
  hostname: string;
  registrableDomain: string;
  defangedUrl: string;
  rawUrl: string;
  verdict: Verdict;
  score: number;
  headline: string;
  topSignalTitle: string;
  result: AnalysisResult;
}

export interface DatabaseMeta {
  version: string;
  lastUpdated: number;
  storageEngine: 'indexeddb' | 'localstorage';
  sizeBytes: number;
  totalCount: number;
  enabledCount: number;
  countsByType: Record<SignatureType, number>;
}

export interface SignaturePack {
  format: 'linkcheck-signatures-v1';
  version: string;
  exportedAt: number;
  entries: SignatureEntry[];
}

export type ActiveTab = 'scanner' | 'database' | 'history' | 'guide';
