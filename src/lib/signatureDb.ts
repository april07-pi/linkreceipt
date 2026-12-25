import type {DatabaseMeta, SignatureEntry, SignaturePack, SignatureType} from '../types';
import {DEFAULT_SIGNATURES, SIGNATURE_DB_VERSION} from './defaultSignatures';

const DB_NAME = 'linkcheck_offline_db';
const DB_VERSION = 1;
const STORE_NAME = 'signatures';
const LS_FALLBACK_KEY = 'linkcheck_signatures_v1';
const META_KEY = 'linkcheck_signatures_meta_v1';

function openIndexedDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, {keyPath: 'id'});
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('IndexedDB open error'));
  });
}

function saveMetaInfo(version: string, lastUpdated: number) {
  try {
    localStorage.setItem(META_KEY, JSON.stringify({version, lastUpdated}));
  } catch {
    // ignore storage quota errors
  }
}

function readMetaInfo(): {version: string; lastUpdated: number} {
  try {
    const raw = localStorage.getItem(META_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as {version?: string; lastUpdated?: number};
      return {
        version: parsed.version || SIGNATURE_DB_VERSION,
        lastUpdated: parsed.lastUpdated || Date.now(),
      };
    }
  } catch {
    // ignore
  }
  return {version: SIGNATURE_DB_VERSION, lastUpdated: Date.now()};
}

function saveToLocalStorage(entries: SignatureEntry[]) {
  try {
    localStorage.setItem(LS_FALLBACK_KEY, JSON.stringify(entries));
  } catch {
    // ignore
  }
}

function loadFromLocalStorage(): SignatureEntry[] | null {
  try {
    const raw = localStorage.getItem(LS_FALLBACK_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as SignatureEntry[]) : null;
  } catch {
    return null;
  }
}

export async function loadSignatures(): Promise<{
  entries: SignatureEntry[];
  engine: 'indexeddb' | 'localstorage';
}> {
  try {
    const db = await openIndexedDb();
    const entries = await new Promise<SignatureEntry[]>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const store = tx.objectStore(STORE_NAME);
      const req = store.getAll();
      req.onsuccess = () => resolve((req.result || []) as SignatureEntry[]);
      req.onerror = () => reject(req.error || new Error('Read failed'));
    });

    if (entries.length === 0) {
      await persistSignatures(DEFAULT_SIGNATURES);
      saveMetaInfo(SIGNATURE_DB_VERSION, Date.now());
      return {entries: DEFAULT_SIGNATURES, engine: 'indexeddb'};
    }

    return {entries, engine: 'indexeddb'};
  } catch {
    const fallback = loadFromLocalStorage();
    if (fallback && fallback.length > 0) {
      return {entries: fallback, engine: 'localstorage'};
    }
    saveToLocalStorage(DEFAULT_SIGNATURES);
    saveMetaInfo(SIGNATURE_DB_VERSION, Date.now());
    return {entries: DEFAULT_SIGNATURES, engine: 'localstorage'};
  }
}

export async function persistSignatures(
  entries: SignatureEntry[]
): Promise<'indexeddb' | 'localstorage'> {
  const now = Date.now();
  const prev = readMetaInfo();
  saveMetaInfo(prev.version, now);

  try {
    const db = await openIndexedDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      const store = tx.objectStore(STORE_NAME);
      store.clear();
      for (const entry of entries) {
        store.put(entry);
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error || new Error('Write failed'));
    });
    return 'indexeddb';
  } catch {
    saveToLocalStorage(entries);
    return 'localstorage';
  }
}

export async function resetSignaturesToDefault(): Promise<{
  entries: SignatureEntry[];
  engine: 'indexeddb' | 'localstorage';
}> {
  const fresh = DEFAULT_SIGNATURES.map((e) => ({...e}));
  saveMetaInfo(SIGNATURE_DB_VERSION, Date.now());
  const engine = await persistSignatures(fresh);
  return {entries: fresh, engine};
}

export function computeDatabaseMeta(
  entries: SignatureEntry[],
  engine: 'indexeddb' | 'localstorage'
): DatabaseMeta {
  const meta = readMetaInfo();
  const serialized = JSON.stringify(entries);
  const sizeBytes = new Blob([serialized]).size;
  const countsByType: Record<SignatureType, number> = {
    blocklist: 0,
    allowlist: 0,
    brand: 0,
    shortener: 0,
    keyword: 0,
  };
  let enabledCount = 0;

  for (const e of entries) {
    if (countsByType[e.type] !== undefined) {
      countsByType[e.type]++;
    }
    if (e.enabled) enabledCount++;
  }

  return {
    version: meta.version,
    lastUpdated: meta.lastUpdated,
    storageEngine: engine,
    sizeBytes,
    totalCount: entries.length,
    enabledCount,
    countsByType,
  };
}

export function exportSignaturePack(entries: SignatureEntry[]): SignaturePack {
  const meta = readMetaInfo();
  return {
    format: 'linkcheck-signatures-v1',
    version: meta.version,
    exportedAt: Date.now(),
    entries,
  };
}

export function parseAndMergeSignaturePack(
  jsonText: string,
  existing: SignatureEntry[]
): {merged: SignatureEntry[]; addedCount: number; skippedCount: number} {
  const parsed = JSON.parse(jsonText) as Partial<SignaturePack> | SignatureEntry[];
  const incomingRaw = Array.isArray(parsed)
    ? parsed
    : Array.isArray(parsed?.entries)
      ? parsed.entries
      : null;

  if (!incomingRaw) {
    throw new Error('Invalid signature pack format. Expected a JSON pack exported by LinkCheck.');
  }

  const validTypes = new Set<SignatureType>(['blocklist', 'allowlist', 'keyword', 'brand', 'shortener']);
  const existingKeys = new Set(existing.map((e) => `${e.type}:${e.value.toLowerCase()}`));
  const merged = [...existing];
  let addedCount = 0;
  let skippedCount = 0;

  for (const item of incomingRaw) {
    if (
      !item ||
      typeof item.value !== 'string' ||
      !item.value.trim() ||
      !validTypes.has(item.type)
    ) {
      skippedCount++;
      continue;
    }

    const cleanVal = item.value.trim().toLowerCase();
    const key = `${item.type}:${cleanVal}`;
    if (existingKeys.has(key)) {
      skippedCount++;
      continue;
    }

    existingKeys.add(key);
    merged.unshift({
      id: `imp-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      type: item.type,
      value: cleanVal,
      label: typeof item.label === 'string' && item.label.trim() ? item.label.trim() : cleanVal,
      category: typeof item.category === 'string' && item.category.trim() ? item.category.trim() : 'Imported Rule',
      source: 'imported',
      enabled: item.enabled !== false,
      addedAt: Date.now(),
      note: typeof item.note === 'string' ? item.note : undefined,
    });
    addedCount++;
  }

  if (!Array.isArray(parsed) && typeof parsed?.version === 'string' && parsed.version.trim()) {
    saveMetaInfo(parsed.version.trim(), Date.now());
  }

  return {merged, addedCount, skippedCount};
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}
