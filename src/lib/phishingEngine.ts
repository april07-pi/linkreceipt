import type {
  AnalysisResult,
  HeuristicSignal,
  SignatureEntry,
  UrlAnatomy,
  Verdict,
} from '../types';
import {
  HIGH_RISK_TLDS,
  MULTI_PART_TLDS,
  SUSPICIOUS_KEYWORDS,
} from './defaultSignatures';

/**
 * Common non-Latin characters visually indistinguishable from Latin ASCII letters.
 * Mapped to their closest ASCII equivalent so homoglyph spoofs are detected cleanly.
 */
const HOMOGLYPH_MAP: Record<string, string> = {
  // Cyrillic lookalikes
  '\u0430': 'a', '\u0410': 'a',
  '\u0435': 'e', '\u0415': 'e',
  '\u0451': 'e', '\u0401': 'e',
  '\u043e': 'o', '\u041e': 'o',
  '\u0440': 'p', '\u0420': 'p',
  '\u0441': 'c', '\u0421': 'c',
  '\u0443': 'y', '\u0423': 'y',
  '\u0445': 'x', '\u0425': 'x',
  '\u0456': 'i', '\u0406': 'i',
  '\u0458': 'j', '\u0408': 'j',
  '\u043a': 'k', '\u041a': 'k',
  '\u043c': 'm', '\u041c': 'm',
  '\u043d': 'h', '\u041d': 'h',
  '\u0442': 't', '\u0422': 't',
  '\u0432': 'b', '\u0412': 'b',
  '\u0455': 's', '\u0405': 's',
  '\u0501': 'd', '\u051b': 'q',
  '\u051d': 'w', '\u04bb': 'h',
  // Greek lookalikes
  '\u03b1': 'a', '\u0391': 'a',
  '\u03b2': 'b', '\u0392': 'b',
  '\u03b5': 'e', '\u0395': 'e',
  '\u03b6': 'z', '\u0396': 'z',
  '\u03b7': 'n', '\u0397': 'h',
  '\u03b9': 'i', '\u0399': 'i',
  '\u03ba': 'k', '\u039a': 'k',
  '\u03bc': 'm', '\u039c': 'm',
  '\u03bd': 'v', '\u039d': 'n',
  '\u03bf': 'o', '\u039f': 'o',
  '\u03c1': 'p', '\u03a1': 'p',
  '\u03c4': 't', '\u03a4': 't',
  '\u03c5': 'u', '\u03a5': 'y',
  '\u03c7': 'x', '\u03a7': 'x',
  // Fullwidth Latin punctuation/digits/letters handled separately via codepoint
};

const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;
const REDIRECT_PARAMS = ['url', 'redirect', 'redirect_uri', 'redirect_url', 'next', 'continue', 'dest', 'destination', 'to', 'goto', 'target', 'r', 'q'];
const EXECUTABLE_EXT_RE = /\.(apk|exe|scr|bat|cmd|msi|iso|vbs|js|jse|wsf|dmg|pkg)(\?|$|#)/i;
const DOUBLE_EXT_RE = /\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|mp4)\.(exe|apk|scr|bat|zip|msi|js|html)(\?|$|#)/i;

/**
 * Turn a clickable URL into a safe, non-clickable text representation (defang).
 */
export function defangUrl(raw: string): string {
  return raw
    .trim()
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]');
}

/**
 * Safely convert defanged URL text (hxxps://a[.]b) back into inspectable form.
 */
export function refangText(raw: string): {text: string; wasDefanged: boolean} {
  let wasDefanged = false;
  let text = raw.replace(/\bhxxps:\/\//gi, () => {
    wasDefanged = true;
    return 'https://';
  });
  text = text.replace(/\bhxxp:\/\//gi, () => {
    wasDefanged = true;
    return 'http://';
  });
  text = text.replace(/\[\.\]/g, () => {
    wasDefanged = true;
    return '.';
  });
  text = text.replace(/\(\.\)/g, () => {
    wasDefanged = true;
    return '.';
  });
  text = text.replace(/\[:\]/g, () => {
    wasDefanged = true;
    return ':';
  });
  return {text, wasDefanged};
}

/**
 * Extract URLs from a raw pasted link OR a full SMS/WhatsApp message.
 * Keeps regexes linear-time so low-end devices never stall.
 */
export function extractUrlsFromText(input: string): {
  primary: string;
  others: string[];
  wasExtracted: boolean;
  wasDefanged: boolean;
} {
  const {text, wasDefanged} = refangText(input.trim());

  // Dangerous non-http schemes first
  const schemeMatch = text.match(/\b(?:javascript|data|vbscript|blob):[^\s"'<>]+/i);
  if (schemeMatch) {
    return {
      primary: schemeMatch[0],
      others: [],
      wasExtracted: schemeMatch[0].length < text.length - 2,
      wasDefanged,
    };
  }

  // Standard http(s) URLs
  const urlMatches = text.match(/https?:\/\/[^\s"'<>]+/gi) || [];
  const cleanedHttp = urlMatches.map((u) => u.replace(/[),.;!?]+$/, ''));

  if (cleanedHttp.length > 0) {
    const unique = Array.from(new Set(cleanedHttp));
    return {
      primary: unique[0],
      others: unique.slice(1, 5),
      wasExtracted: unique[0].length < text.length - 2,
      wasDefanged,
    };
  }

  // Bare domains (including Unicode / punycode)
  const bareMatches = text.match(/(?:^|[\s(>])((?:[\p{L}\p{N}-]+\.)+[\p{L}]{2,24}(?::\d{1,5})?(?:\/[^\s"'<>)]*)?)/giu) || [];
  const cleanedBare = bareMatches
    .map((m) => m.trim().replace(/^[(>]/, '').replace(/[),.;!?]+$/, ''))
    .filter((m) => m.includes('.') && !/^\d+\.\d+$/.test(m));

  if (cleanedBare.length > 0) {
    const unique = Array.from(new Set(cleanedBare));
    return {
      primary: unique[0],
      others: unique.slice(1, 5),
      wasExtracted: unique[0].length < text.length - 2,
      wasDefanged,
    };
  }

  // Raw IPv4 or integer IP
  const ipMatch = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:\/[^\s"'<>]*)?/);
  if (ipMatch) {
    return {
      primary: ipMatch[0],
      others: [],
      wasExtracted: ipMatch[0].length < text.length - 2,
      wasDefanged,
    };
  }

  return {
    primary: text,
    others: [],
    wasExtracted: false,
    wasDefanged,
  };
}

function getRegistrableDomain(hostname: string): {
  registrableDomain: string;
  subdomain: string;
  tld: string;
} {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  if (!clean || isIpLike(clean).isIp) {
    return {registrableDomain: clean, subdomain: '', tld: ''};
  }

  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 1) {
    return {registrableDomain: clean, subdomain: '', tld: ''};
  }

  if (parts.length >= 3) {
    const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    if (MULTI_PART_TLDS.has(lastTwo)) {
      return {
        registrableDomain: parts.slice(-3).join('.'),
        subdomain: parts.slice(0, -3).join('.'),
        tld: lastTwo,
      };
    }
  }

  return {
    registrableDomain: parts.slice(-2).join('.'),
    subdomain: parts.slice(0, -2).join('.'),
    tld: parts[parts.length - 1],
  };
}

function isIpLike(hostname: string): {isIp: boolean; kind: string} {
  const host = hostname.replace(/^\[|\]$/g, '');
  // Standard IPv4
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) {
    const octets = host.split('.').map(Number);
    if (octets.every((n) => n >= 0 && n <= 255)) {
      return {isIp: true, kind: 'IPv4 address'};
    }
  }
  // IPv6
  if (host.includes(':')) {
    return {isIp: true, kind: 'IPv6 address'};
  }
  // Single integer obfuscated IP (e.g. 3232235777)
  if (/^\d{6,10}$/.test(host)) {
    return {isIp: true, kind: 'Decimal integer IP'};
  }
  // Hex or octal IP parts (e.g. 0x7f.0.0.1)
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){1,3}$/i.test(host) && /0x|^0[0-7]/i.test(host)) {
    return {isIp: true, kind: 'Obfuscated hex/octal IP'};
  }
  return {isIp: false, kind: ''};
}

function shannonEntropy(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = value.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 100) / 100;
}

function normalizeConfusables(input: string): {
  skeleton: string;
  homoglyphIndices: number[];
  hasNonAscii: boolean;
} {
  let skeleton = '';
  const homoglyphIndices: number[] = [];
  let hasNonAscii = false;

  const chars = Array.from(input);
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i];
    const code = ch.codePointAt(0) || 0;
    if (HOMOGLYPH_MAP[ch]) {
      skeleton += HOMOGLYPH_MAP[ch];
      homoglyphIndices.push(i);
      hasNonAscii = true;
    } else if (code > 127) {
      hasNonAscii = true;
      homoglyphIndices.push(i);
      skeleton += ch;
    } else {
      skeleton += ch.toLowerCase();
    }
  }

  return {skeleton, homoglyphIndices, hasNonAscii};
}

function applyLeetSkeleton(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/!/g, 'i')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/8/g, 'b')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  if (Math.abs(a.length - b.length) > 3) return 4;

  const prev = new Array<number>(b.length + 1);
  const curr = new Array<number>(b.length + 1);
  for (let j = 0; j <= b.length; j++) prev[j] = j;

  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
    }
    for (let j = 0; j <= b.length; j++) prev[j] = curr[j];
  }
  return prev[b.length];
}

function hostMatchesDomain(hostname: string, target: string): boolean {
  const h = hostname.toLowerCase().replace(/\.$/, '');
  const t = target.toLowerCase().replace(/\.$/, '');
  return h === t || h.endsWith(`.${t}`);
}

/**
 * Extract the real Unicode host portion before URL parser converts it to punycode,
 * so homoglyph letters are preserved for highlighting.
 */
function extractRawHostname(urlStr: string): string {
  const withoutScheme = urlStr.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '');
  const authority = withoutScheme.split(/[/?#]/)[0] || '';
  const afterAt = authority.includes('@') ? authority.split('@').pop() || '' : authority;
  if (afterAt.startsWith('[')) {
    const end = afterAt.indexOf(']');
    return end >= 0 ? afterAt.slice(0, end + 1) : afterAt;
  }
  return afterAt.split(':')[0] || '';
}

function getScoreVerdict(score: number): Verdict {
  if (score >= 55) return 'high';
  if (score >= 25) return 'suspicious';
  return 'low';
}

function buildAdvice(verdict: Verdict, signals: HeuristicSignal[], hasShortener: boolean): string[] {
  const ids = new Set(signals.map((s) => s.id));
  if (verdict === 'high') {
    const tips = [
      'Do not open this link, sign in, or share any OTP, PIN, or card details.',
      'Open the company or bank’s official app directly, or type the website address yourself.',
      'Delete the message or report it as spam inside your messaging app.',
    ];
    if (ids.has('executable-download') || ids.has('double-extension')) {
      tips[1] = 'Never install APK or executable files sent via SMS, WhatsApp, or email.';
    }
    return tips;
  }
  if (verdict === 'suspicious') {
    const tips = [
      'Pause before tapping — check the sender’s number or email address independently.',
      'If it asks for payment, login, or personal info, contact the organization using an official number.',
    ];
    if (hasShortener) {
      tips.push('Shortened links hide their destination; ask the sender for the full web address.');
    }
    return tips;
  }
  return [
    'No major offline warning signs were detected for this link.',
    'Still check that the website matches the sender before entering passwords or payment info.',
    'Offline checks cannot detect brand-new hacked pages — stay cautious with unexpected messages.',
  ];
}

function makeSummary(verdict: Verdict, signals: HeuristicSignal[]): {headline: string; summary: string} {
  const topRisks = signals.filter((s) => s.severity === 'danger' || s.severity === 'warning');
  if (verdict === 'high') {
    const reason = topRisks[0]?.title.toLowerCase() || 'multiple phishing indicators';
    return {
      headline: 'High risk — likely scam or phishing',
      summary: `Strong warning signs found, led by ${reason}. Keep this link closed.`,
    };
  }
  if (verdict === 'suspicious') {
    const reason = topRisks[0]?.title.toLowerCase() || 'unusual link traits';
    return {
      headline: 'Caution — looks suspicious',
      summary: `This link shows warning signs (${reason}). Verify it another way before opening.`,
    };
  }
  return {
    headline: 'Low risk — no red flags found',
    summary: 'Passed all local heuristic checks and did not match known scam signatures.',
  };
}

export function analyzeUrl(
  rawInput: string,
  signatures: SignatureEntry[],
  depth = 0
): AnalysisResult {
  const started = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const trimmed = rawInput.trim();
  const extraction = extractUrlsFromText(trimmed);
  const extractedUrl = extraction.primary;
  const activeSignatures = signatures.filter((s) => s.enabled);

  const signals: HeuristicSignal[] = [];
  const matchedSignatures: SignatureEntry[] = [];
  let score = 0;

  const addSignal = (signal: HeuristicSignal) => {
    signals.push(signal);
    score += signal.points;
  };

  // Special case: dangerous URI schemes
  if (/^(javascript|data|vbscript):/i.test(extractedUrl)) {
    const scheme = extractedUrl.split(':')[0].toLowerCase();
    addSignal({
      id: 'dangerous-scheme',
      title: `Executable ${scheme}: link`,
      explanation: `Links starting with "${scheme}:" run code or fake web content directly in the browser instead of opening a real website.`,
      severity: 'danger',
      points: 95,
      evidence: extractedUrl.slice(0, 80),
    });

    const anatomy: UrlAnatomy = {
      rawInput: trimmed,
      extractedUrl,
      normalizedUrl: extractedUrl,
      scheme,
      hasUserInfo: false,
      hostname: '',
      subdomain: '',
      registrableDomain: '',
      tld: '',
      port: '',
      path: extractedUrl.slice(scheme.length + 1),
      query: '',
      fragment: '',
      homoglyphIndices: [],
      isPunycode: false,
      isIpAddress: false,
      entropy: shannonEntropy(extractedUrl),
    };

    const finalScore = Math.min(100, Math.max(0, score));
    const verdict = getScoreVerdict(finalScore);
    const {headline, summary} = makeSummary(verdict, signals);
    const ended = typeof performance !== 'undefined' ? performance.now() : Date.now();

    return {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      timestamp: Date.now(),
      verdict,
      score: finalScore,
      headline,
      summary,
      advice: buildAdvice(verdict, signals, false),
      anatomy,
      signals,
      matchedSignatures,
      defangedUrl: defangUrl(extractedUrl),
      durationMs: Math.max(0.1, Math.round((ended - started) * 10) / 10),
      wasExtractedFromText: extraction.wasExtracted,
      wasDefangedInput: extraction.wasDefanged,
      otherUrlsFound: extraction.others,
    };
  }

  // Zero-width / RTL override characters
  if (ZERO_WIDTH_RE.test(extractedUrl)) {
    addSignal({
      id: 'hidden-unicode',
      title: 'Hidden or text-reversing characters',
      explanation: 'Contains invisible control characters that can make a dangerous link look like a safe one.',
      severity: 'danger',
      points: 45,
    });
  }

  // Ensure URL has a scheme for parsing
  const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(extractedUrl);
  const candidateForParse = hasExplicitScheme ? extractedUrl : `https://${extractedUrl}`;
  const rawDisplayHost = extractRawHostname(candidateForParse);

  let parsed: URL | null = null;
  try {
    parsed = new URL(candidateForParse);
  } catch {
    parsed = null;
  }

  if (!parsed) {
    addSignal({
      id: 'malformed-url',
      title: 'Malformed or unreadable address',
      explanation: 'This text could not be parsed as a valid web address. Check for typos or hidden spaces.',
      severity: 'warning',
      points: 30,
      evidence: extractedUrl.slice(0, 80),
    });

    const anatomy: UrlAnatomy = {
      rawInput: trimmed,
      extractedUrl,
      normalizedUrl: extractedUrl,
      scheme: hasExplicitScheme ? extractedUrl.split(':')[0].toLowerCase() : 'unknown',
      hasUserInfo: extractedUrl.includes('@'),
      hostname: rawDisplayHost || extractedUrl,
      subdomain: '',
      registrableDomain: rawDisplayHost || extractedUrl,
      tld: '',
      port: '',
      path: '',
      query: '',
      fragment: '',
      homoglyphIndices: [],
      isPunycode: extractedUrl.toLowerCase().includes('xn--'),
      isIpAddress: false,
      entropy: shannonEntropy(extractedUrl),
    };

    const finalScore = Math.min(100, Math.max(0, score));
    const verdict = getScoreVerdict(finalScore);
    const {headline, summary} = makeSummary(verdict, signals);
    const ended = typeof performance !== 'undefined' ? performance.now() : Date.now();

    return {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      timestamp: Date.now(),
      verdict,
      score: finalScore,
      headline,
      summary,
      advice: buildAdvice(verdict, signals, false),
      anatomy,
      signals,
      matchedSignatures,
      defangedUrl: defangUrl(extractedUrl),
      durationMs: Math.max(0.1, Math.round((ended - started) * 10) / 10),
      wasExtractedFromText: extraction.wasExtracted,
      wasDefangedInput: extraction.wasDefanged,
      otherUrlsFound: extraction.others,
    };
  }

  const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
  const punyHostname = parsed.hostname.toLowerCase();
  const displayHost = rawDisplayHost || punyHostname;
  const userInfo = parsed.username || parsed.password
    ? `${parsed.username}${parsed.password ? ':•••' : ''}`
    : undefined;
  const hasUserInfo = Boolean(userInfo) || extractedUrl.split(/[/?#]/)[0].includes('@');
  const ipInfo = isIpLike(punyHostname);
  const {registrableDomain, subdomain, tld} = getRegistrableDomain(punyHostname);
  const isPunycode = punyHostname.includes('xn--') || displayHost.toLowerCase().includes('xn--');
  const confusableCheck = normalizeConfusables(displayHost);
  const domainMainLabel = registrableDomain.split('.')[0] || '';
  const entropy = shannonEntropy(domainMainLabel);
  const lowerFull = `${displayHost}${parsed.pathname}${parsed.search}`.toLowerCase();

  // 1. Check Allowlist signature match
  let isAllowlisted = false;
  for (const sig of activeSignatures) {
    if (sig.type === 'allowlist' && hostMatchesDomain(punyHostname, sig.value)) {
      isAllowlisted = true;
      matchedSignatures.push(sig);
      break;
    }
  }

  // 2. Check Blocklist signature match (highest priority)
  let isBlocklisted = false;
  for (const sig of activeSignatures) {
    if (sig.type === 'blocklist' && hostMatchesDomain(punyHostname, sig.value)) {
      isBlocklisted = true;
      matchedSignatures.push(sig);
      addSignal({
        id: 'signature-blocklist',
        title: `Matched known scam signature: ${sig.label}`,
        explanation: sig.note || `This domain matches an entry in your local ${sig.category.toLowerCase()} blocklist.`,
        severity: 'danger',
        points: 85,
        evidence: sig.value,
      });
      break;
    }
  }

  // 3. Check shortener signature match
  let isShortener = false;
  for (const sig of activeSignatures) {
    if (sig.type === 'shortener' && hostMatchesDomain(punyHostname, sig.value)) {
      isShortener = true;
      matchedSignatures.push(sig);
      addSignal({
        id: 'url-shortener',
        title: `Shortened link hides destination (${sig.label})`,
        explanation: 'Shorteners conceal where a link really leads. Avoid entering passwords or money details without verifying the full address.',
        severity: 'warning',
        points: 26,
        evidence: sig.value,
      });
      break;
    }
  }

  // 4. Check '@' userinfo authority trick
  if (hasUserInfo) {
    addSignal({
      id: 'userinfo-at',
      title: 'Uses "@" to disguise the real site',
      explanation: `Browsers ignore everything before "@". You are actually visiting "${punyHostname}", not "${userInfo}".`,
      severity: 'danger',
      points: 52,
      evidence: `${userInfo || ''}@${punyHostname}`,
    });
  }

  // 5. Raw IP / obfuscated IP host
  if (ipInfo.isIp) {
    addSignal({
      id: 'raw-ip-host',
      title: `Uses raw ${ipInfo.kind} instead of a domain name`,
      explanation: 'Real banks, shops, and postal services use registered domain names, not bare IP numbers.',
      severity: 'danger',
      points: 46,
      evidence: punyHostname,
    });
  }

  // 6. Punycode / Homoglyph lookalike characters
  if (isPunycode || confusableCheck.hasNonAscii) {
    addSignal({
      id: 'homoglyph-idn',
      title: 'Lookalike or non-Latin characters in domain',
      explanation: isPunycode
        ? 'This domain uses punycode ("xn--") encoding to display international characters that can imitate familiar English letters.'
        : 'Contains characters from another alphabet that look nearly identical to Latin letters — a common brand-spoofing trick.',
      severity: 'danger',
      points: 48,
      evidence: `${displayHost}${isPunycode && displayHost !== punyHostname ? ` (${punyHostname})` : ''}`,
    });
  }

  // 7. Brand impersonation & typosquatting
  if (!isAllowlisted && !ipInfo.isIp) {
    const cleanRegDomain = confusableCheck.skeleton
      .replace(/\.$/, '')
      .split('.')
      .slice(0, -1)
      .join('.');
    const leetRegDomain = applyLeetSkeleton(cleanRegDomain);
    const domainParts = punyHostname.split('.').slice(0, -1);
    const leetMainLabel = applyLeetSkeleton(domainMainLabel);
    const pathLower = `${parsed.pathname}${parsed.search}`.toLowerCase();

    let brandFlagged = false;
    for (const sig of activeSignatures) {
      if (sig.type !== 'brand') continue;
      const brand = sig.value.toLowerCase();
      if (brand.length < 3) continue;

      const officialDomains = (sig.note || '')
        .split(',')
        .map((d) => d.trim().toLowerCase())
        .filter(Boolean);
      const isOfficial = officialDomains.some((d) => hostMatchesDomain(punyHostname, d));
      if (isOfficial) continue;

      // Exact brand in subdomain (e.g. paypal.com.verify-login.xyz)
      if (subdomain && (subdomain.toLowerCase().includes(brand) || normalizeConfusables(subdomain).skeleton.includes(brand))) {
        matchedSignatures.push(sig);
        addSignal({
          id: 'brand-subdomain',
          title: `Mentions ${sig.label} in a subdomain of another site`,
          explanation: `The real website owner is "${registrableDomain}", not ${sig.label}. Scammers put trusted names before the main domain to fool readers.`,
          severity: 'danger',
          points: 48,
          evidence: `${subdomain}.${registrableDomain}`,
        });
        brandFlagged = true;
        break;
      }

      // Brand name embedded inside registrable domain with extra words (e.g. capitec-verify.xyz)
      if (
        brand.length >= 4 &&
        (registrableDomain.includes(brand) || leetRegDomain.includes(brand)) &&
        !domainParts.every((p) => p === brand)
      ) {
        matchedSignatures.push(sig);
        const viaSubstitution = !registrableDomain.includes(brand);
        addSignal({
          id: 'brand-domain-spoof',
          title: viaSubstitution
            ? `Substitutes characters to look like ${sig.label}`
            : `Impersonates ${sig.label} on an unofficial domain`,
          explanation: officialDomains.length
            ? `"${registrableDomain}" is not an official ${sig.label} domain (typically ${officialDomains[0]}).`
            : `"${registrableDomain}" combines ${sig.label}'s name with extra words or characters.`,
          severity: 'danger',
          points: viaSubstitution ? 52 : 42,
          evidence: registrableDomain,
        });
        brandFlagged = true;
        break;
      }

      // Typosquatting via Levenshtein edit distance 1 (or 2 for long brands)
      const labelTokens = domainMainLabel.split('-').filter((t) => t.length >= 4);
      const allLabels = [leetMainLabel, ...labelTokens.map(applyLeetSkeleton)];
      const maxDist = brand.length >= 7 ? 2 : 1;
      for (const token of allLabels) {
        if (brand.length >= 5 && Math.abs(token.length - brand.length) <= maxDist) {
          const dist = levenshtein(token, brand);
          if (dist > 0 && dist <= maxDist) {
            matchedSignatures.push(sig);
            addSignal({
              id: 'brand-typosquat',
              title: `Misspelled lookalike of ${sig.label}`,
              explanation: `"${registrableDomain}" is just ${dist} character${dist > 1 ? 's' : ''} away from ${sig.label} — a classic typosquatting tactic.`,
              severity: 'danger',
              points: 46,
              evidence: registrableDomain,
            });
            brandFlagged = true;
            break;
          }
        }
      }
      if (brandFlagged) break;

      // Brand mentioned prominently in path alongside urgent keywords
      if (brand.length >= 4 && pathLower.includes(`/${brand}`) && /(login|verify|secure|update|claim|refund|account)/.test(pathLower)) {
        matchedSignatures.push(sig);
        addSignal({
          id: 'brand-path-lure',
          title: `References ${sig.label} inside an unofficial page path`,
          explanation: `This link points to "${registrableDomain}" but puts "${brand}" in the path along with account wording.`,
          severity: 'warning',
          points: 24,
          evidence: `${registrableDomain}${parsed.pathname.slice(0, 36)}`,
        });
        break;
      }
    }
  }

  // 8. High-risk TLD check
  const topTld = tld.split('.').pop() || '';
  if (topTld && HIGH_RISK_TLDS.has(topTld) && !isAllowlisted) {
    addSignal({
      id: 'high-risk-tld',
      title: `Uses high-risk domain ending (.${topTld})`,
      explanation: `The ".${topTld}" ending is inexpensive and frequently abused for temporary phishing and giveaway scams.`,
      severity: 'warning',
      points: 22,
      evidence: `.${topTld}`,
    });
  }

  // 9. Deep subdomain chaining
  const subParts = subdomain ? subdomain.split('.').filter(Boolean) : [];
  if (subParts.length >= 3 && !isAllowlisted) {
    addSignal({
      id: 'deep-subdomains',
      title: `Excessive subdomain layers (${subParts.length} levels)`,
      explanation: 'Long chains of subdomains push the true domain name out of view on small phone screens.',
      severity: 'warning',
      points: 20,
      evidence: `${subdomain}.${registrableDomain}`,
    });
  } else if (subParts.length === 2 && !isAllowlisted && /(secure|login|verify|auth|account|bank|update|support)/i.test(subdomain)) {
    addSignal({
      id: 'deceptive-subdomain',
      title: 'Action keywords stacked in subdomain',
      explanation: 'Places words like "secure" or "login" ahead of an unfamiliar main domain to create false trust.',
      severity: 'warning',
      points: 16,
      evidence: subdomain,
    });
  }

  // 10. Signature database keyword rules
  for (const sig of activeSignatures) {
    if (sig.type !== 'keyword') continue;
    if (lowerFull.includes(sig.value.toLowerCase())) {
      matchedSignatures.push(sig);
      addSignal({
        id: `sig-kw-${sig.id}`,
        title: `Matched lure pattern: ${sig.label}`,
        explanation: `Found "${sig.value}" inside this link, matching a rule in your local signature database.`,
        severity: 'warning',
        points: 24,
        evidence: sig.value,
      });
    }
  }

  // 11. Built-in social engineering / urgency keyword scoring (capped to prevent spammy over-counting)
  if (!isAllowlisted) {
    const matchedTerms: string[] = [];
    let kwPoints = 0;
    for (const kw of SUSPICIOUS_KEYWORDS) {
      if (lowerFull.includes(kw.term)) {
        matchedTerms.push(kw.term);
        kwPoints += kw.weight;
      }
    }
    if (matchedTerms.length >= 2) {
      const capped = Math.min(34, kwPoints);
      addSignal({
        id: 'lure-keywords',
        title: 'Multiple high-pressure or account keywords',
        explanation: 'Combines words commonly used to rush victims into logging in, paying a fee, or handing over codes.',
        severity: capped >= 22 ? 'danger' : 'warning',
        points: capped,
        evidence: matchedTerms.slice(0, 5).join(', '),
      });
    } else if (matchedTerms.length === 1 && kwPoints >= 12) {
      addSignal({
        id: 'lure-keyword-single',
        title: `Sensitive lure keyword ("${matchedTerms[0]}")`,
        explanation: 'Be extra careful when an unexpected link references codes, suspension, prizes, or urgent action.',
        severity: 'warning',
        points: 14,
        evidence: matchedTerms[0],
      });
    }
  }

  // 12. Unencrypted HTTP check
  if (scheme === 'http' && hasExplicitScheme) {
    const asksSensitive = /(login|signin|password|otp|pin|bank|card|verify|pay|account|wallet)/i.test(lowerFull);
    addSignal({
      id: 'insecure-http',
      title: asksSensitive
        ? 'Unencrypted HTTP link asking for sensitive details'
        : 'Uses unencrypted HTTP connection',
      explanation: asksSensitive
        ? 'Anything entered on an "http://" page travels in plain text and is a strong sign of a spoofed site.'
        : 'This link lacks HTTPS encryption. Avoid entering passwords, codes, or payment details.',
      severity: asksSensitive ? 'danger' : 'warning',
      points: asksSensitive ? 32 : 12,
      evidence: 'http://',
    });
  }

  // 13. Non-standard port
  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    addSignal({
      id: 'nonstandard-port',
      title: `Uses unusual port (:${parsed.port})`,
      explanation: 'Standard public websites use default ports (80/443). Unusual ports are often temporary or compromised servers.',
      severity: 'warning',
      points: 20,
      evidence: `:${parsed.port}`,
    });
  }

  // 14. Double file extension or executable lure
  if (DOUBLE_EXT_RE.test(parsed.pathname)) {
    addSignal({
      id: 'double-extension',
      title: 'Disguised file with double extension',
      explanation: 'Appears to be a document or image, but ends with an installable program or script file.',
      severity: 'danger',
      points: 58,
      evidence: parsed.pathname.split('/').pop() || parsed.pathname,
    });
  } else if (EXECUTABLE_EXT_RE.test(parsed.pathname)) {
    addSignal({
      id: 'executable-download',
      title: 'Direct link to an installable app or executable file',
      explanation: 'Downloading apps (such as .apk) or programs from random links can install spyware or banking trojans.',
      severity: 'danger',
      points: 45,
      evidence: parsed.pathname.split('/').pop() || parsed.pathname,
    });
  }

  // 15. Excessive length & random high-entropy hostname
  if (extractedUrl.length > 110 && !isAllowlisted) {
    addSignal({
      id: 'excessive-length',
      title: `Unusually long URL (${extractedUrl.length} characters)`,
      explanation: 'Attackers often pad URLs with long parameters to hide the destination or mimic tracking codes.',
      severity: 'info',
      points: 10,
      evidence: `${extractedUrl.length} chars`,
    });
  }

  const hyphenCount = (registrableDomain.match(/-/g) || []).length;
  if (hyphenCount >= 3 && !isAllowlisted) {
    addSignal({
      id: 'hyphen-spam',
      title: `Many hyphens in domain (${hyphenCount})`,
      explanation: 'Scammers register long hyphenated domains to mimic official names after the real domain is taken.',
      severity: 'warning',
      points: 16,
      evidence: registrableDomain,
    });
  }

  if (!ipInfo.isIp && !isAllowlisted && domainMainLabel.length >= 12 && entropy >= 3.6) {
    addSignal({
      id: 'high-entropy-domain',
      title: 'Domain name looks randomly generated',
      explanation: 'Automated scam kits often spin up gibberish domain names to evade simple blocklists.',
      severity: 'warning',
      points: 18,
      evidence: domainMainLabel,
    });
  }

  // 16. Excessive percent-encoding obfuscation
  const encodedCount = (extractedUrl.match(/%[0-9a-f]{2}/gi) || []).length;
  if (encodedCount >= 8 && !isAllowlisted) {
    addSignal({
      id: 'percent-encoding',
      title: 'Heavy URL character encoding',
      explanation: `Contains ${encodedCount} percent-encoded bytes, which can be used to obscure suspicious keywords or redirects.`,
      severity: 'info',
      points: 12,
      evidence: `${encodedCount} encoded chars`,
    });
  }

  // 17. Nested open-redirect inspection (recursive depth <= 1)
  let nestedRedirect: AnalysisResult['nestedRedirect'];
  if (depth === 0) {
    for (const param of REDIRECT_PARAMS) {
      const value = parsed.searchParams.get(param);
      if (!value) continue;
      if (/^https?:\/\//i.test(value) || /^hxxps?:\/\//i.test(value)) {
        const subResult = analyzeUrl(value, signatures, 1);
        nestedRedirect = {
          param,
          targetUrl: value,
          verdict: subResult.verdict,
          score: subResult.score,
          hostname: subResult.anatomy.hostname || subResult.defangedUrl,
        };
        if (subResult.score >= 25) {
          addSignal({
            id: 'open-redirect',
            title: `Forwards to a ${subResult.verdict === 'high' ? 'high-risk' : 'suspicious'} site via "?${param}="`,
            explanation: `Even if "${registrableDomain}" looks familiar, this link immediately redirects you to "${subResult.anatomy.hostname}".`,
            severity: subResult.verdict === 'high' ? 'danger' : 'warning',
            points: subResult.verdict === 'high' ? Math.max(40, Math.round(subResult.score * 0.75)) : 22,
            evidence: subResult.anatomy.hostname,
          });
        }
        break;
      }
    }
  }

  // 18. Verified official allowlist reassurance (only if no major red flags like open redirect)
  if (isAllowlisted && !isBlocklisted && !hasUserInfo && !nestedRedirect) {
    const matchedAllow = matchedSignatures.find((s) => s.type === 'allowlist');
    addSignal({
      id: 'allowlist-match',
      title: `Matches verified domain: ${matchedAllow?.label || registrableDomain}`,
      explanation: 'This host matches an official domain in your local allowlist. Still double-check unexpected messages.',
      severity: 'safe',
      points: -30,
      evidence: matchedAllow?.value || registrableDomain,
    });
  } else if (isAllowlisted && nestedRedirect && nestedRedirect.score >= 25) {
    // Do not let allowlist hide a malicious open redirect
    score = Math.max(score, nestedRedirect.score);
  }

  // Ensure score is bounded and clean baseline signal exists
  const finalScore = Math.min(100, Math.max(0, Math.round(score)));
  const verdict = getScoreVerdict(finalScore);

  if (signals.length === 0) {
    signals.push({
      id: 'clean-heuristics',
      title: 'Passed all local heuristic checks',
      explanation: 'No impersonation, obfuscation, suspicious TLD, or known scam signatures were detected offline.',
      severity: 'safe',
      points: 0,
      evidence: registrableDomain,
    });
  }

  // Sort signals: danger -> warning -> info -> safe
  const severityRank = {danger: 0, warning: 1, info: 2, safe: 3};
  signals.sort((a, b) => severityRank[a.severity] - severityRank[b.severity] || b.points - a.points);

  const anatomy: UrlAnatomy = {
    rawInput: trimmed,
    extractedUrl,
    normalizedUrl: parsed.href,
    scheme,
    hasUserInfo,
    userInfo,
    hostname: displayHost,
    subdomain,
    registrableDomain,
    tld,
    port: parsed.port,
    path: parsed.pathname === '/' ? '' : parsed.pathname,
    query: parsed.search,
    fragment: parsed.hash,
    homoglyphIndices: confusableCheck.homoglyphIndices,
    isPunycode,
    isIpAddress: ipInfo.isIp,
    entropy,
  };

  const {headline, summary} = makeSummary(verdict, signals);
  const ended = typeof performance !== 'undefined' ? performance.now() : Date.now();

  return {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: Date.now(),
    verdict,
    score: finalScore,
    headline,
    summary,
    advice: buildAdvice(verdict, signals, isShortener),
    anatomy,
    signals,
    matchedSignatures,
    defangedUrl: defangUrl(parsed.href),
    durationMs: Math.max(0.1, Math.round((ended - started) * 10) / 10),
    wasExtractedFromText: extraction.wasExtracted,
    wasDefangedInput: extraction.wasDefanged,
    nestedRedirect,
    otherUrlsFound: extraction.others,
  };
}
