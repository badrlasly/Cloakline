/**
 * Cloakline Core Engine — Zero-Dependency Reversible PII & Secret Redaction
 * MIT License — Runs 100% locally in Browser, Node.js, Deno, or Edge runtimes.
 */

import {
  generateRandomSaltHex,
  generateSessionId,
  sha256SaltedFingerprint,
} from './crypto';

export type RedactionMode = 'token' | 'mask' | 'block';
export type Severity = 'critical' | 'high' | 'standard';
export type RuleCategory = 'secrets' | 'financial' | 'identity' | 'network' | 'custom';
export type ComplianceFramework = 'GDPR' | 'SOC2' | 'PCI-DSS' | 'HIPAA';

export const DEFAULT_MAX_INPUT_LENGTH = 2_000_000;
export const DEFAULT_MAX_RULE_MS = 1_000;
export const MAX_CUSTOM_REGEX_LENGTH = 256;
export const MAX_CUSTOM_REGEX_NESTING = 6;
export const DEFAULT_MAX_CSV_LENGTH = 5_000_000;
export const DEFAULT_MAX_CSV_ROWS = 100_000;
export const DEFAULT_MAX_CSV_COLUMNS = 1_000;

export interface DetectorRule {
  id: string;
  name: string;
  tokenPrefix: string;
  category: RuleCategory;
  severity: Severity;
  frameworks: ComplianceFramework[];
  description: string;
  enabled: boolean;
  builtIn: boolean;
  patternSource: string;
  flags: string;
  captureGroup?: number;
  validationKind?: 'luhn' | 'iban' | 'entropy' | 'ipv4';
}

export interface CustomRuleDefinition {
  id: string;
  name: string;
  tokenPrefix: string;
  severity: Severity;
  patternSource: string;
  description: string;
  enabled: boolean;
}

export interface RedactionOptions {
  mode: RedactionMode;
  disabledRuleIds?: string[];
  customRules?: CustomRuleDefinition[];
  entropyThreshold?: number;
  allowlist?: string[];
  sessionId?: string;
  maxInputLength?: number;
  maxRuleMs?: number;
}

export interface Finding {
  id: string;
  ruleId: string;
  ruleName: string;
  category: RuleCategory;
  severity: Severity;
  frameworks: ComplianceFramework[];
  start: number;
  end: number;
  original: string;
  replacement: string;
  tokenKey: string;
  entropy?: number;
  validatedBy?: string;
}

export interface SafeFindingSummary {
  id: string;
  ruleId: string;
  ruleName: string;
  category: RuleCategory;
  severity: Severity;
  frameworks: ComplianceFramework[];
  replacement: string;
  tokenKey: string;
  validatedBy?: string;
}

export interface VaultEntry {
  token: string;
  original: string;
  ruleId: string;
  ruleName: string;
  category: RuleCategory;
  severity: Severity;
  count: number;
  frameworks: ComplianceFramework[];
}

export interface LocalSessionVault {
  schema: 'cloakline.session.vault.v1';
  sessionId: string;
  createdAt: string;
  entries: VaultEntry[];
}

export interface RedactionStats {
  totalFindings: number;
  uniqueValues: number;
  bySeverity: Record<Severity, number>;
  byCategory: Record<RuleCategory, number>;
  byFramework: Record<ComplianceFramework, number>;
  processingMs: number;
  truncated: boolean;
  truncationWarning?: string;
}

/**
 * Full internal redaction result (contains originalText & vault — keep strictly local!).
 * For external/AI integrations, use redactForExternal() or toSafeOutput().
 */
export interface RedactionResult {
  sessionId: string;
  originalText: string;
  redactedText: string;
  mode: RedactionMode;
  findings: Finding[];
  vault: VaultEntry[];
  stats: RedactionStats;
}

/**
 * Externally shareable output guaranteed to exclude originalText, raw originals, and vault mappings.
 */
export interface SafeRedactionOutput {
  schema: 'cloakline.safe.v1';
  sessionId: string;
  redactedText: string;
  mode: RedactionMode;
  stats: RedactionStats;
  findingsSummary: SafeFindingSummary[];
}

export interface RestoreOptions {
  expectedSessionId?: string;
  strictSession?: boolean;
}

export interface RestoreResult {
  restoredText: string;
  restoredCount: number;
  unresolvedTokens: string[];
  sessionId?: string;
}

export interface CsvColumnSummary {
  index: number;
  header: string;
  findingsCount: number;
  detectedRules: string[];
  highestSeverity: Severity | null;
}

export interface CsvScrubOptions extends RedactionOptions {
  neutralizeFormulas?: boolean;
  maxCsvLength?: number;
  maxRows?: number;
  maxColumns?: number;
}

export interface CsvScrubResult {
  sessionId: string;
  headers: string[];
  originalRows: string[][];
  scrubbedRows: string[][];
  scrubbedCsv: string;
  totalCellsScrubbed: number;
  totalFindings: number;
  columnSummaries: CsvColumnSummary[];
  vault: VaultEntry[];
  findings: Finding[];
}

export const BUILT_IN_RULES: DetectorRule[] = [
  {
    id: 'pem_private_key',
    name: 'PEM Private Key Block',
    tokenPrefix: 'PRIVATE_KEY',
    category: 'secrets',
    severity: 'critical',
    frameworks: ['SOC2', 'GDPR'],
    description: 'Detects RSA (up to 8192-bit), EC, OpenSSH, and PKCS8 private key blocks.',
    enabled: true,
    builtIn: true,
    patternSource:
      '-----BEGIN [A-Z0-9 ]{1,32}PRIVATE KEY-----[\\s\\S]{16,16384}?-----END [A-Z0-9 ]{1,32}PRIVATE KEY-----',
    flags: 'g',
  },
  {
    id: 'db_connection_uri',
    name: 'Database Connection URI',
    tokenPrefix: 'DB_URI',
    category: 'secrets',
    severity: 'critical',
    frameworks: ['SOC2', 'PCI-DSS'],
    description: 'Detects Postgres, MongoDB, MySQL, Redis, and AMQP URIs with embedded credentials.',
    enabled: true,
    builtIn: true,
    patternSource:
      '(?:postgres(?:ql)?|mongodb(?:\\+srv)?|mysql|redis|rediss|amqp):\\/\\/[^:\\s"\'<>]+:[^@\\s"\'<>]+@[^\\s"\',;)<>]+',
    flags: 'gi',
  },
  {
    id: 'anthropic_key',
    name: 'Anthropic API Key',
    tokenPrefix: 'ANTHROPIC_KEY',
    category: 'secrets',
    severity: 'critical',
    frameworks: ['SOC2'],
    description: 'Detects Anthropic Claude API secret keys (sk-ant-...).',
    enabled: true,
    builtIn: true,
    patternSource: '\\bsk-ant-(?:api\\d{2}-)?[A-Za-z0-9_-]{20,}\\b',
    flags: 'g',
  },
  {
    id: 'openai_key',
    name: 'OpenAI API Key',
    tokenPrefix: 'OPENAI_KEY',
    category: 'secrets',
    severity: 'critical',
    frameworks: ['SOC2'],
    description: 'Detects OpenAI project, service-account, and standard API secret keys.',
    enabled: true,
    builtIn: true,
    patternSource: '\\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\\b',
    flags: 'g',
  },
  {
    id: 'aws_access_key',
    name: 'AWS Access Key ID',
    tokenPrefix: 'AWS_KEY',
    category: 'secrets',
    severity: 'critical',
    frameworks: ['SOC2', 'PCI-DSS'],
    description: 'Detects IAM access key identifiers (AKIA, ASIA, ABIA, ACCA).',
    enabled: true,
    builtIn: true,
    patternSource: '\\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\\b',
    flags: 'g',
  },
  {
    id: 'github_token',
    name: 'GitHub Access Token',
    tokenPrefix: 'GITHUB_TOKEN',
    category: 'secrets',
    severity: 'critical',
    frameworks: ['SOC2'],
    description: 'Detects classic and fine-grained GitHub personal and OAuth tokens.',
    enabled: true,
    builtIn: true,
    patternSource: '\\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{22,})\\b',
    flags: 'g',
  },
  {
    id: 'stripe_key',
    name: 'Stripe API Key',
    tokenPrefix: 'STRIPE_KEY',
    category: 'secrets',
    severity: 'critical',
    frameworks: ['SOC2', 'PCI-DSS'],
    description: 'Detects Stripe live and restricted secret keys.',
    enabled: true,
    builtIn: true,
    patternSource: '\\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\\b',
    flags: 'g',
  },
  {
    id: 'slack_token',
    name: 'Slack Bot / User Token',
    tokenPrefix: 'SLACK_TOKEN',
    category: 'secrets',
    severity: 'critical',
    frameworks: ['SOC2'],
    description: 'Detects Slack bot, app, and user OAuth tokens.',
    enabled: true,
    builtIn: true,
    patternSource: '\\bxox[baprs]-[0-9]{8,13}-[0-9]{8,13}-[A-Za-z0-9]{16,}\\b',
    flags: 'g',
  },
  {
    id: 'google_api_key',
    name: 'Google Cloud API Key',
    tokenPrefix: 'GCP_KEY',
    category: 'secrets',
    severity: 'critical',
    frameworks: ['SOC2'],
    description: 'Detects Google Cloud and Firebase API keys (AIza...).',
    enabled: true,
    builtIn: true,
    patternSource: '\\bAIza[0-9A-Za-z_-]{35}\\b',
    flags: 'g',
  },
  {
    id: 'jwt_token',
    name: 'JSON Web Token (JWT)',
    tokenPrefix: 'JWT',
    category: 'secrets',
    severity: 'high',
    frameworks: ['SOC2', 'GDPR'],
    description: 'Detects signed three-segment Bearer or session JWT payloads.',
    enabled: true,
    builtIn: true,
    patternSource: '\\beyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b',
    flags: 'g',
  },
  {
    id: 'env_high_entropy_secret',
    name: 'High-Entropy Secret Assignment',
    tokenPrefix: 'SECRET',
    category: 'secrets',
    severity: 'critical',
    frameworks: ['SOC2'],
    description:
      'Detects .env or JSON secret assignments (snake_case & camelCase like apiKey, clientSecret, accessToken) validated with Shannon entropy.',
    enabled: true,
    builtIn: true,
    patternSource:
      '(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|AUTH_?KEY|AUTH_?TOKEN|ACCESS_?TOKEN|CLIENT_?SECRET|PRIVATE_?KEY|SIGNING_?KEY)[A-Z0-9_]{0,32}["\']?\\s*[:=]\\s*["\']?([A-Za-z0-9_\\/+=-]{14,256})["\']?',
    flags: 'gi',
    captureGroup: 1,
    validationKind: 'entropy',
  },
  {
    id: 'credit_card',
    name: 'Payment Card (Luhn Verified)',
    tokenPrefix: 'CARD',
    category: 'financial',
    severity: 'high',
    frameworks: ['PCI-DSS', 'GDPR'],
    description: 'Detects 13 to 19 digit payment cards verified using the Luhn checksum algorithm.',
    enabled: true,
    builtIn: true,
    patternSource: '\\b\\d(?:[ -]?\\d){12,18}\\b',
    flags: 'g',
    validationKind: 'luhn',
  },
  {
    id: 'iban',
    name: 'IBAN Bank Account (Mod-97)',
    tokenPrefix: 'IBAN',
    category: 'financial',
    severity: 'high',
    frameworks: ['PCI-DSS', 'GDPR'],
    description: 'Detects international bank account numbers validated with ISO 13616 Mod-97 checksum.',
    enabled: true,
    builtIn: true,
    patternSource: '\\b[A-Z]{2}\\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\\b',
    flags: 'g',
    validationKind: 'iban',
  },
  {
    id: 'us_ssn',
    name: 'US Social Security Number',
    tokenPrefix: 'SSN',
    category: 'identity',
    severity: 'high',
    frameworks: ['HIPAA', 'GDPR', 'SOC2'],
    description: 'Detects formatted 9-digit US Social Security Numbers excluding invalid area codes.',
    enabled: true,
    builtIn: true,
    patternSource: '\\b(?!000|666|9\\d\\d)\\d{3}-(?!00)\\d{2}-(?!0000)\\d{4}\\b',
    flags: 'g',
  },
  {
    id: 'email_address',
    name: 'Email Address',
    tokenPrefix: 'EMAIL',
    category: 'identity',
    severity: 'standard',
    frameworks: ['GDPR', 'HIPAA'],
    description: 'Detects ASCII and internationalized Unicode (RFC 6531) email addresses.',
    enabled: true,
    builtIn: true,
    patternSource:
      '(?<![\\p{L}\\p{N}._%+-])[\\p{L}\\p{N}._%+-]{1,64}@[\\p{L}\\p{N}.-]{1,253}\\.[\\p{L}]{2,24}(?![\\p{L}\\p{N}])',
    flags: 'gu',
  },
  {
    id: 'phone_number',
    name: 'Phone Number',
    tokenPrefix: 'PHONE',
    category: 'identity',
    severity: 'standard',
    frameworks: ['GDPR', 'HIPAA'],
    description: 'Detects international (+E.164) and North American formatted telephone numbers.',
    enabled: true,
    builtIn: true,
    patternSource:
      '(?:\\+\\d{1,3}[\\s.-]?)?(?:\\(\\d{3}\\)|\\b\\d{3})[\\s.-]\\d{3}[\\s.-]\\d{4}\\b',
    flags: 'g',
  },
  {
    id: 'ipv4_address',
    name: 'IPv4 Address',
    tokenPrefix: 'IP',
    category: 'network',
    severity: 'standard',
    frameworks: ['GDPR', 'SOC2'],
    description: 'Detects routable and internal IPv4 host addresses (excludes 0.0.0.0 and 127.0.0.1).',
    enabled: true,
    builtIn: true,
    patternSource: '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b',
    flags: 'g',
    validationKind: 'ipv4',
  },
];

const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 3,
  high: 2,
  standard: 1,
};

const VALID_TOKEN_RE = /^<[A-Z0-9_]+_\d+>$/;

/**
 * Luhn checksum validation for payment card numbers.
 */
export function luhnCheck(raw: string): boolean {
  const digits = raw.replace(/[^0-9]/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * ISO 13616 Mod-97 checksum validation for IBANs.
 */
export function ibanCheck(raw: string): boolean {
  const cleaned = raw.replace(/\s+/g, '').toUpperCase();
  if (cleaned.length < 15 || cleaned.length > 34) return false;
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(cleaned)) return false;

  const rearranged = cleaned.slice(4) + cleaned.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55;
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

/**
 * Valid IPv4 check excluding 0.0.0.0 and 127.0.0.1 loopback placeholders.
 */
export function isValidNonLoopbackIpv4(raw: string): boolean {
  const parts = raw.split('.');
  if (parts.length !== 4) return false;
  for (const p of parts) {
    if (p.length > 1 && p.startsWith('0')) return false;
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  if (raw === '0.0.0.0' || raw === '127.0.0.1') return false;
  return true;
}

/**
 * Computes Shannon entropy in bits per character.
 */
export function shannonEntropy(input: string): number {
  if (!input || input.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

function readQuantifierAt(pattern: string, index: number): { isQuantifier: boolean; isRepeating: boolean; nextIndex: number } {
  const ch = pattern[index];
  if (ch === '+' || ch === '*') {
    const lazy = pattern[index + 1] === '?' ? 1 : 0;
    return { isQuantifier: true, isRepeating: true, nextIndex: index + 1 + lazy };
  }
  if (ch === '?') {
    const lazy = pattern[index + 1] === '?' ? 1 : 0;
    return { isQuantifier: true, isRepeating: false, nextIndex: index + 1 + lazy };
  }
  if (ch === '{') {
    const slice = pattern.slice(index);
    const braceMatch = /^\{(\d+)(?:,(\d*))?\}\??/.exec(slice);
    if (braceMatch) {
      const min = Number(braceMatch[1]);
      const maxStr = braceMatch[2];
      const max = maxStr === undefined ? min : maxStr === '' ? Infinity : Number(maxStr);
      return {
        isQuantifier: true,
        isRepeating: max > 1,
        nextIndex: index + braceMatch[0].length,
      };
    }
  }
  return { isQuantifier: false, isRepeating: false, nextIndex: index };
}

/**
 * Static structural ReDoS analyzer for user-authored custom regular expressions.
 * Rejects nested quantifiers, quantified alternations, backreferences, unbounded lookbehinds,
 * excessive repetition bounds, and excessive nesting depth.
 */
function analyzeRegexSafety(pattern: string): { safe: boolean; reason?: string } {
  if (pattern.length > MAX_CUSTOM_REGEX_LENGTH) {
    return {
      safe: false,
      reason: `Pattern exceeds maximum length of ${MAX_CUSTOM_REGEX_LENGTH} characters.`,
    };
  }

  // Reject backreferences (\1..\9) which can produce NP-complete backtracking
  let inCharClass = false;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === '\\') {
      const next = pattern[i + 1];
      if (!inCharClass && next && /[1-9]/.test(next)) {
        return {
          safe: false,
          reason: 'Backreferences (\\1-\\9) are disallowed in custom rules to prevent ReDoS.',
        };
      }
      i += 1;
      continue;
    }
    if (ch === '[' && !inCharClass) {
      inCharClass = true;
    } else if (ch === ']' && inCharClass) {
      inCharClass = false;
    }
  }

  // Check for excessive bounded repetitions like {500} or {1,1000}
  const repRe = /\{(\d+)(?:,(\d*))?\}/g;
  let repMatch: RegExpExecArray | null;
  while ((repMatch = repRe.exec(pattern)) !== null) {
    const min = Number(repMatch[1]);
    const max = repMatch[2] ? Number(repMatch[2]) : min;
    if (min > 100 || max > 200) {
      return {
        safe: false,
        reason: 'Quantifier repetition bounds exceed safe limits (max 100 min / 200 upper).',
      };
    }
  }

  // Reject adjacent unbounded wildcards (.*.*, .+.+, .*+, etc.)
  if (/\.[*+]\??\.[*+]/.test(pattern)) {
    return {
      safe: false,
      reason: 'Adjacent unbounded wildcard quantifiers are disallowed to prevent backtracking.',
    };
  }

  // Stack-based group analysis (nested quantifiers, quantified alternations, lookbehinds)
  interface GroupFrame {
    hasInnerRepeater: boolean;
    hasAlternation: boolean;
    isLookbehind: boolean;
  }

  const stack: GroupFrame[] = [];
  inCharClass = false;

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];

    if (ch === '\\') {
      i += 1;
      continue;
    }
    if (ch === '[' && !inCharClass) {
      inCharClass = true;
      continue;
    }
    if (ch === ']' && inCharClass) {
      inCharClass = false;
      continue;
    }
    if (inCharClass) continue;

    if (ch === '(') {
      if (stack.length >= MAX_CUSTOM_REGEX_NESTING) {
        return {
          safe: false,
          reason: `Pattern exceeds maximum group nesting depth (${MAX_CUSTOM_REGEX_NESTING}).`,
        };
      }
      const isLookbehind =
        pattern.slice(i, i + 4) === '(?<=' || pattern.slice(i, i + 4) === '(?<!';
      stack.push({ hasInnerRepeater: false, hasAlternation: false, isLookbehind });
      continue;
    }

    if (ch === '|') {
      if (stack.length > 0) {
        stack[stack.length - 1].hasAlternation = true;
      }
      continue;
    }

    if (ch === ')') {
      const frame = stack.pop();
      if (!frame) continue;

      if (frame.isLookbehind && frame.hasInnerRepeater) {
        return {
          safe: false,
          reason: 'Variable-length quantifiers inside lookbehind assertions are disallowed.',
        };
      }

      const q = readQuantifierAt(pattern, i + 1);
      if (q.isRepeating) {
        if (frame.hasInnerRepeater) {
          return {
            safe: false,
            reason:
              'Nested quantifiers (e.g. (a+)+ or ([a-z]+)*) are blocked to prevent catastrophic backtracking (ReDoS).',
          };
        }
        if (frame.hasAlternation) {
          return {
            safe: false,
            reason:
              'Repeated alternation groups (e.g. (a|aa)+) are blocked to prevent ReDoS. Rewrite without overlapping alternation inside a repeating group.',
          };
        }
      }

      // Propagate inner repeater flag to parent group
      if (stack.length > 0 && (frame.hasInnerRepeater || q.isRepeating)) {
        stack[stack.length - 1].hasInnerRepeater = true;
      }
      if (q.isQuantifier) {
        i = q.nextIndex - 1;
      }
      continue;
    }

    // Track quantifiers on atoms inside the current group
    const q = readQuantifierAt(pattern, i);
    if (q.isQuantifier) {
      if (q.isRepeating && stack.length > 0) {
        stack[stack.length - 1].hasInnerRepeater = true;
      }
      i = q.nextIndex - 1;
    }
  }

  return { safe: true };
}

/**
 * Validates a user-authored regex string against syntax errors, empty matches,
 * static ReDoS constructs, and an adversarial canary probe.
 */
export function validateCustomRegex(patternSource: string): { valid: boolean; error?: string } {
  if (typeof patternSource !== 'string') {
    return { valid: false, error: 'Pattern must be a string.' };
  }
  const trimmed = patternSource.trim();
  if (!trimmed) {
    return { valid: false, error: 'Pattern cannot be empty.' };
  }

  const safety = analyzeRegexSafety(trimmed);
  if (!safety.safe) {
    return { valid: false, error: safety.reason ?? 'Pattern rejected by ReDoS safety check.' };
  }

  let re: RegExp;
  try {
    re = new RegExp(trimmed, 'g');
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : 'Invalid regular expression.',
    };
  }

  if (re.test('')) {
    return { valid: false, error: 'Pattern must not match empty strings.' };
  }

  // Adversarial canary timing probe on short backtracking-trigger inputs
  const probes = [
    `${'a'.repeat(28)}!`,
    `${'0'.repeat(28)}!`,
    `${'a-'.repeat(14)}!`,
    `${' '.repeat(24)}!`,
  ];
  const now = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());
  for (const probe of probes) {
    re.lastIndex = 0;
    const t0 = now();
    re.exec(probe);
    const elapsed = now() - t0;
    if (elapsed > 15) {
      return {
        valid: false,
        error: 'Pattern triggered slow backtracking during safety probe and was rejected.',
      };
    }
  }

  return { valid: true };
}

/**
 * Formats a partial mask while preserving recognizable edge characters.
 */
export function formatPartialMask(original: string, category: RuleCategory, ruleId: string): string {
  if (ruleId === 'email_address' && original.includes('@')) {
    const [local, domain] = original.split('@');
    const maskedLocal =
      local.length <= 2 ? `${local[0] ?? '*'}***` : `${local[0]}***${local[local.length - 1]}`;
    return `${maskedLocal}@${domain}`;
  }
  if (ruleId === 'credit_card') {
    const digits = original.replace(/[^0-9]/g, '');
    return `•••• •••• •••• ${digits.slice(-4)}`;
  }
  if (ruleId === 'us_ssn') {
    return `•••-••-${original.slice(-4)}`;
  }
  if (ruleId === 'pem_private_key') {
    return '-----BEGIN PRIVATE KEY----- [MASKED] -----END PRIVATE KEY-----';
  }
  if (original.length <= 8) {
    return '•'.repeat(Math.max(4, original.length));
  }
  const head = category === 'secrets' ? 4 : 2;
  const tail = 3;
  return `${original.slice(0, head)}••••••${original.slice(-tail)}`;
}

interface CandidateMatch {
  rule: DetectorRule;
  start: number;
  end: number;
  original: string;
  entropy?: number;
  validatedBy?: string;
}

/**
 * Deterministic reversible & irreversible text redaction engine.
 * Enforces input size caps, ReDoS-checked custom rules, per-rule execution budgets,
 * and collision-free token allocation.
 */
export function redactText(input: string, options: RedactionOptions): RedactionResult {
  if (typeof input !== 'string') {
    throw new TypeError('Input to redactText must be a string.');
  }
  const maxInputLength = options.maxInputLength ?? DEFAULT_MAX_INPUT_LENGTH;
  if (input.length > maxInputLength) {
    throw new RangeError(
      `Input length (${input.length.toLocaleString()} chars) exceeds the safety limit of ${maxInputLength.toLocaleString()} characters. Split very large payloads into chunks.`,
    );
  }

  const now = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());
  const startedAt = now();
  const mode = options.mode;
  const sessionId = options.sessionId ?? generateSessionId();
  const disabledSet = new Set(options.disabledRuleIds ?? []);
  const entropyThreshold = options.entropyThreshold ?? 3.6;
  const maxRuleMs = options.maxRuleMs ?? DEFAULT_MAX_RULE_MS;
  const allowSet = new Set((options.allowlist ?? []).map((item) => item.trim()).filter(Boolean));

  const activeRules: DetectorRule[] = [
    ...BUILT_IN_RULES.filter((r) => r.enabled && !disabledSet.has(r.id)),
    ...(options.customRules ?? [])
      .filter((cr) => cr.enabled && validateCustomRegex(cr.patternSource).valid)
      .map(
        (cr): DetectorRule => ({
          id: cr.id,
          name: cr.name,
          tokenPrefix: cr.tokenPrefix.toUpperCase().replace(/[^A-Z0-9_]/g, '_') || 'CUSTOM',
          category: 'custom',
          severity: cr.severity,
          frameworks: ['SOC2', 'GDPR'],
          description: cr.description || 'User-defined custom redaction rule.',
          enabled: true,
          builtIn: false,
          patternSource: cr.patternSource,
          flags: 'g',
        }),
      ),
  ];

  const candidates: CandidateMatch[] = [];

  const MAX_MATCHES_PER_RULE = 250_000;
  let truncated = false;
  let truncationWarning: string | undefined;

  // Record any pre-existing <TOKEN_N> literals already inside the raw source text
  // to prevent Token Collision / Substitution attacks during restoreText().
  const existingLiterals = new Set<string>();
  const literalScanRe = /<[A-Z0-9_]+_\d+>/g;
  let litMatch: RegExpExecArray | null;
  while ((litMatch = literalScanRe.exec(input)) !== null) {
    existingLiterals.add(litMatch[0]);
  }

  for (const rule of activeRules) {
    const flags = rule.flags.includes('g') ? rule.flags : `${rule.flags}g`;
    let regex: RegExp;
    try {
      regex = new RegExp(rule.patternSource, flags);
    } catch {
      continue;
    }

    let match: RegExpExecArray | null;
    let matchCount = 0;
    const ruleStart = now();

    while ((match = regex.exec(input)) !== null) {
      matchCount += 1;
      if (matchCount > MAX_MATCHES_PER_RULE) {
        truncated = true;
        truncationWarning = `Rule "${rule.name}" reached the safety limit of ${MAX_MATCHES_PER_RULE.toLocaleString()} matches. Split very large files into smaller chunks.`;
        break;
      }
      if (matchCount % 256 === 0 && now() - ruleStart > maxRuleMs) {
        truncated = true;
        truncationWarning = `Rule "${rule.name}" exceeded the ${maxRuleMs}ms execution budget and was halted safely. Simplify the rule or split the input.`;
        break;
      }
      if (match[0].length === 0) {
        regex.lastIndex += 1;
        continue;
      }

      let targetText = match[0];
      let start = match.index;
      if (rule.captureGroup && match[rule.captureGroup]) {
        targetText = match[rule.captureGroup];
        const innerOffset = match[0].indexOf(targetText);
        if (innerOffset >= 0) {
          start = match.index + innerOffset;
        }
      }
      const end = start + targetText.length;

      if (allowSet.has(targetText)) {
        continue;
      }

      let entropy: number | undefined;
      let validatedBy: string | undefined;

      if (rule.validationKind === 'luhn') {
        if (!luhnCheck(targetText)) continue;
        validatedBy = 'Luhn checksum';
      } else if (rule.validationKind === 'iban') {
        if (!ibanCheck(targetText)) continue;
        validatedBy = 'ISO 13616 Mod-97';
      } else if (rule.validationKind === 'ipv4') {
        if (!isValidNonLoopbackIpv4(targetText)) continue;
        validatedBy = 'Octet bounds';
      } else if (rule.validationKind === 'entropy') {
        if (VALID_TOKEN_RE.test(targetText)) continue;
        entropy = shannonEntropy(targetText);
        if (entropy < entropyThreshold) continue;
        validatedBy = `Shannon ${entropy.toFixed(2)} bits`;
      }

      candidates.push({
        rule,
        start,
        end,
        original: targetText,
        entropy,
        validatedBy,
      });
    }
  }

  // Resolve overlapping spans: earlier start first, then higher severity, then longer span
  candidates.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    const sevDiff = SEVERITY_WEIGHT[b.rule.severity] - SEVERITY_WEIGHT[a.rule.severity];
    if (sevDiff !== 0) return sevDiff;
    return b.end - b.start - (a.end - a.start);
  });

  const resolved: CandidateMatch[] = [];
  let cursorEnd = -1;
  for (const item of candidates) {
    if (item.start >= cursorEnd) {
      resolved.push(item);
      cursorEnd = item.end;
    }
  }

  // Deterministic collision-free token map keyed by rule prefix + exact original value
  const tokenByKey = new Map<string, string>();
  const prefixCounts = new Map<string, number>();
  const vaultMap = new Map<string, VaultEntry>();

  const findings: Finding[] = [];
  const chunks: string[] = [];
  let lastIndex = 0;

  resolved.forEach((item, idx) => {
    const dedupeKey = `${item.rule.tokenPrefix}::${item.original}`;
    let token = tokenByKey.get(dedupeKey);
    if (!token) {
      let nextNum = (prefixCounts.get(item.rule.tokenPrefix) ?? 0) + 1;
      let candidateToken = `<${item.rule.tokenPrefix}_${nextNum}>`;
      while (existingLiterals.has(candidateToken)) {
        nextNum += 1;
        candidateToken = `<${item.rule.tokenPrefix}_${nextNum}>`;
      }
      prefixCounts.set(item.rule.tokenPrefix, nextNum);
      token = candidateToken;
      tokenByKey.set(dedupeKey, token);
    }

    let replacement = token;
    if (mode === 'mask') {
      replacement = formatPartialMask(item.original, item.rule.category, item.rule.id);
    } else if (mode === 'block') {
      replacement = `[REDACTED_${item.rule.tokenPrefix}]`;
    }

    chunks.push(input.slice(lastIndex, item.start), replacement);
    lastIndex = item.end;

    findings.push({
      id: `f_${idx + 1}`,
      ruleId: item.rule.id,
      ruleName: item.rule.name,
      category: item.rule.category,
      severity: item.rule.severity,
      frameworks: item.rule.frameworks,
      start: item.start,
      end: item.end,
      original: item.original,
      replacement,
      tokenKey: token,
      entropy: item.entropy,
      validatedBy: item.validatedBy,
    });

    const existingVault = vaultMap.get(token);
    if (existingVault) {
      existingVault.count += 1;
    } else {
      vaultMap.set(token, {
        token,
        original: item.original,
        ruleId: item.rule.id,
        ruleName: item.rule.name,
        category: item.rule.category,
        severity: item.rule.severity,
        count: 1,
        frameworks: item.rule.frameworks,
      });
    }
  });

  chunks.push(input.slice(lastIndex));
  const output = chunks.join('');

  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, standard: 0 };
  const byCategory: Record<RuleCategory, number> = {
    secrets: 0,
    financial: 0,
    identity: 0,
    network: 0,
    custom: 0,
  };
  const byFramework: Record<ComplianceFramework, number> = {
    GDPR: 0,
    SOC2: 0,
    'PCI-DSS': 0,
    HIPAA: 0,
  };

  for (const f of findings) {
    bySeverity[f.severity] += 1;
    byCategory[f.category] += 1;
    for (const fw of f.frameworks) {
      byFramework[fw] += 1;
    }
  }

  const finishedAt = now();

  return {
    sessionId,
    originalText: input,
    redactedText: output,
    mode,
    findings,
    vault: Array.from(vaultMap.values()),
    stats: {
      totalFindings: findings.length,
      uniqueValues: vaultMap.size,
      bySeverity,
      byCategory,
      byFramework,
      processingMs: Number(Math.max(0.1, finishedAt - startedAt).toFixed(2)),
      truncated,
      truncationWarning,
    },
  };
}

/**
 * Strips all raw secrets, originalText, and vault mappings from a RedactionResult,
 * returning a payload safe to serialize or forward to an external AI / API service.
 */
export function toSafeOutput(result: RedactionResult): SafeRedactionOutput {
  return {
    schema: 'cloakline.safe.v1',
    sessionId: result.sessionId,
    redactedText: result.redactedText,
    mode: result.mode,
    stats: {
      ...result.stats,
      bySeverity: { ...result.stats.bySeverity },
      byCategory: { ...result.stats.byCategory },
      byFramework: { ...result.stats.byFramework },
    },
    findingsSummary: result.findings.map((f) => ({
      id: f.id,
      ruleId: f.ruleId,
      ruleName: f.ruleName,
      category: f.category,
      severity: f.severity,
      frameworks: [...f.frameworks],
      replacement: f.replacement,
      tokenKey: f.tokenKey,
      validatedBy: f.validatedBy,
    })),
  };
}

/**
 * Safe-by-default SDK entry point for AI / external integrations.
 * Strictly separates externally shareable redacted output from the local-only session vault.
 */
export function redactForExternal(
  input: string,
  options: RedactionOptions,
): { safePayload: SafeRedactionOutput; localVault: LocalSessionVault } {
  const full = redactText(input, options);
  return {
    safePayload: toSafeOutput(full),
    localVault: {
      schema: 'cloakline.session.vault.v1',
      sessionId: full.sessionId,
      createdAt: new Date().toISOString(),
      entries: full.vault,
    },
  };
}

/**
 * Deterministically re-hydrates (restores) tokens inside external/AI output using a local Vault.
 * Uses single-pass replacement (immune to nested/chained placeholder expansion) and supports
 * explicit session-ID verification to block cross-session restoration accidents.
 */
export function restoreText(
  redactedInput: string,
  vaultOrSession: VaultEntry[] | LocalSessionVault,
  options?: RestoreOptions,
): RestoreResult {
  if (typeof redactedInput !== 'string') {
    throw new TypeError('Input to restoreText must be a string.');
  }

  let entries: VaultEntry[];
  let vaultSessionId: string | undefined;

  if (Array.isArray(vaultOrSession)) {
    entries = vaultOrSession;
  } else if (
    vaultOrSession &&
    typeof vaultOrSession === 'object' &&
    Array.isArray(vaultOrSession.entries)
  ) {
    entries = vaultOrSession.entries;
    vaultSessionId = vaultOrSession.sessionId;
  } else {
    throw new TypeError('Vault must be an array of VaultEntry or a LocalSessionVault.');
  }

  if (options?.expectedSessionId) {
    const strict = options.strictSession !== false;
    if (!vaultSessionId || vaultSessionId !== options.expectedSessionId) {
      if (strict) {
        throw new Error(
          'Vault session mismatch: refusing to restore tokens with a vault from a different or unverified session.',
        );
      }
    }
  }

  const tokenMap = new Map<string, string>();
  for (const entry of entries) {
    if (
      entry &&
      typeof entry.token === 'string' &&
      typeof entry.original === 'string' &&
      VALID_TOKEN_RE.test(entry.token)
    ) {
      tokenMap.set(entry.token, entry.original);
    }
  }

  let restoredCount = 0;
  const unresolvedSet = new Set<string>();

  // Single-pass replacement ensures restored values containing token-like strings are never re-expanded
  const restoredText = redactedInput.replace(/<([A-Z0-9_]+_\d+)>/g, (fullMatch) => {
    const realValue = tokenMap.get(fullMatch);
    if (realValue !== undefined) {
      restoredCount += 1;
      return realValue;
    }
    unresolvedSet.add(fullMatch);
    return fullMatch;
  });

  return {
    restoredText,
    restoredCount,
    unresolvedTokens: Array.from(unresolvedSet),
    sessionId: vaultSessionId,
  };
}

/**
 * RFC-4180 compliant CSV parser with UTF-8 BOM stripping and resource bounds.
 */
export function parseCsv(
  csvText: string,
  limits?: { maxCsvLength?: number; maxRows?: number; maxColumns?: number },
): string[][] {
  if (typeof csvText !== 'string') {
    throw new TypeError('CSV input must be a string.');
  }
  const maxLen = limits?.maxCsvLength ?? DEFAULT_MAX_CSV_LENGTH;
  const maxRows = limits?.maxRows ?? DEFAULT_MAX_CSV_ROWS;
  const maxCols = limits?.maxColumns ?? DEFAULT_MAX_CSV_COLUMNS;

  // Strip leading UTF-8 BOM if present
  const normalized = csvText.startsWith('\uFEFF') ? csvText.slice(1) : csvText;

  if (normalized.length > maxLen) {
    throw new RangeError(
      `CSV size (${normalized.length.toLocaleString()} chars) exceeds safety limit of ${maxLen.toLocaleString()} characters.`,
    );
  }

  const rows: string[][] = [];
  let currentRow: string[] = [];
  let currentField = '';
  let inQuotes = false;

  const pushRow = () => {
    currentRow.push(currentField);
    if (currentRow.length > maxCols) {
      throw new RangeError(`CSV row exceeds maximum allowed column count (${maxCols}).`);
    }
    rows.push(currentRow);
    if (rows.length > maxRows) {
      throw new RangeError(`CSV exceeds maximum allowed row count (${maxRows.toLocaleString()}).`);
    }
    currentRow = [];
    currentField = '';
  };

  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    const next = normalized[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        currentField += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        currentField += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      currentRow.push(currentField);
      if (currentRow.length > maxCols) {
        throw new RangeError(`CSV row exceeds maximum allowed column count (${maxCols}).`);
      }
      currentField = '';
    } else if (ch === '\r' && next === '\n') {
      pushRow();
      i += 1;
    } else if (ch === '\n' || ch === '\r') {
      pushRow();
    } else {
      currentField += ch;
    }
  }

  if (currentField.length > 0 || currentRow.length > 0) {
    pushRow();
  }

  return rows.filter((row) => !(row.length === 1 && row[0].trim() === ''));
}

/**
 * Neutralizes spreadsheet formula injection (leading =, +, -, @, tab, CR, LF — including
 * whitespace-prefixed formulas) while preserving plain numeric negatives like -42.50.
 */
export function neutralizeCsvFormula(cell: string): string {
  if (!cell) return cell;
  // Allow plain negative numbers like -42 or -12.50 (with optional surrounding spaces)
  if (/^\s*-\d+(?:\.\d+)?\s*$/.test(cell)) {
    return cell;
  }
  const firstChar = cell[0];
  const trimmedFirst = cell.replace(/^[ \t\r\n]+/, '')[0];
  if (
    firstChar === '=' ||
    firstChar === '+' ||
    firstChar === '-' ||
    firstChar === '@' ||
    firstChar === '\t' ||
    firstChar === '\r' ||
    firstChar === '\n' ||
    trimmedFirst === '=' ||
    trimmedFirst === '+' ||
    trimmedFirst === '-' ||
    trimmedFirst === '@'
  ) {
    return `'${cell}`;
  }
  return cell;
}

/**
 * Serializes rows into RFC-4180 CSV format with optional formula injection neutralization.
 */
export function serializeCsv(rows: string[][], neutralizeFormulas = true): string {
  return rows
    .map((row) =>
      row
        .map((rawCell) => {
          const cell = neutralizeFormulas ? neutralizeCsvFormula(rawCell) : rawCell;
          if (/[",\n\r]/.test(cell)) {
            return `"${cell.replace(/"/g, '""')}"`;
          }
          return cell;
        })
        .join(','),
    )
    .join('\n');
}

/**
 * Scrubs structured CSV files cell-by-cell while preserving column headers, extra malformed columns,
 * collision-free cross-row tokens, and spreadsheet formula safety.
 */
export function scrubCsv(csvText: string, options: CsvScrubOptions): CsvScrubResult {
  const sessionId = options.sessionId ?? generateSessionId();
  const parsed = parseCsv(csvText, {
    maxCsvLength: options.maxCsvLength,
    maxRows: options.maxRows,
    maxColumns: options.maxColumns,
  });

  if (parsed.length === 0) {
    return {
      sessionId,
      headers: [],
      originalRows: [],
      scrubbedRows: [],
      scrubbedCsv: '',
      totalCellsScrubbed: 0,
      totalFindings: 0,
      columnSummaries: [],
      vault: [],
      findings: [],
    };
  }

  // Normalize inconsistent row widths so malformed extra columns are still scrubbed and never dropped
  const maxWidth = parsed.reduce((max, row) => Math.max(max, row.length), 0);
  const headers = [...parsed[0]];
  while (headers.length < maxWidth) {
    headers.push(`column_${headers.length + 1}`);
  }
  const originalRows = parsed.slice(1).map((row) => {
    if (row.length === maxWidth) return row;
    const padded = [...row];
    while (padded.length < maxWidth) padded.push('');
    return padded;
  });

  const scrubbedRows: string[][] = [];

  const columnFindings = headers.map(() => ({
    count: 0,
    rules: new Set<string>(),
    highestSeverity: null as Severity | null,
  }));

  // Track any pre-existing token literals across the entire CSV to guarantee collision-free numbering
  const existingCsvLiterals = new Set<string>();
  const literalRe = /<[A-Z0-9_]+_\d+>/g;
  let litMatch: RegExpExecArray | null;
  while ((litMatch = literalRe.exec(csvText)) !== null) {
    existingCsvLiterals.add(litMatch[0]);
  }

  const globalTokenByKey = new Map<string, string>();
  const globalPrefixCounts = new Map<string, number>();
  const globalVault = new Map<string, VaultEntry>();
  const allFindings: Finding[] = [];
  let totalCellsScrubbed = 0;

  for (let r = 0; r < originalRows.length; r += 1) {
    const row = originalRows[r];
    const nextRow: string[] = [];

    for (let c = 0; c < headers.length; c += 1) {
      const cell = row[c] ?? '';
      const cellRes = redactText(cell, { ...options, sessionId });

      if (cellRes.findings.length === 0) {
        nextRow.push(cell);
        continue;
      }

      totalCellsScrubbed += 1;

      const cellChunks: string[] = [];
      let lastIdx = 0;
      for (const f of cellRes.findings) {
        const prefix = f.tokenKey.replace(/^<|_\d+>$/g, '');
        const dedupeKey = `${prefix}::${f.original}`;
        let token = globalTokenByKey.get(dedupeKey);
        if (!token) {
          let nextNum = (globalPrefixCounts.get(prefix) ?? 0) + 1;
          let candidate = `<${prefix}_${nextNum}>`;
          while (existingCsvLiterals.has(candidate)) {
            nextNum += 1;
            candidate = `<${prefix}_${nextNum}>`;
          }
          globalPrefixCounts.set(prefix, nextNum);
          token = candidate;
          globalTokenByKey.set(dedupeKey, token);
        }

        const replacement =
          options.mode === 'token'
            ? token
            : options.mode === 'mask'
              ? formatPartialMask(f.original, f.category, f.ruleId)
              : `[REDACTED_${prefix}]`;

        cellChunks.push(cell.slice(lastIdx, f.start), replacement);
        lastIdx = f.end;

        allFindings.push({
          ...f,
          id: `csv_r${r + 1}_c${c + 1}_${allFindings.length + 1}`,
          tokenKey: token,
          replacement,
        });

        const existingVault = globalVault.get(token);
        if (existingVault) {
          existingVault.count += 1;
        } else {
          globalVault.set(token, {
            token,
            original: f.original,
            ruleId: f.ruleId,
            ruleName: f.ruleName,
            category: f.category,
            severity: f.severity,
            count: 1,
            frameworks: f.frameworks,
          });
        }

        const colInfo = columnFindings[c];
        colInfo.count += 1;
        colInfo.rules.add(f.ruleName);
        if (
          !colInfo.highestSeverity ||
          SEVERITY_WEIGHT[f.severity] > SEVERITY_WEIGHT[colInfo.highestSeverity]
        ) {
          colInfo.highestSeverity = f.severity;
        }
      }
      cellChunks.push(cell.slice(lastIdx));
      nextRow.push(cellChunks.join(''));
    }
    scrubbedRows.push(nextRow);
  }

  const columnSummaries: CsvColumnSummary[] = headers.map((header, index) => ({
    index,
    header,
    findingsCount: columnFindings[index].count,
    detectedRules: Array.from(columnFindings[index].rules),
    highestSeverity: columnFindings[index].highestSeverity,
  }));

  return {
    sessionId,
    headers,
    originalRows,
    scrubbedRows,
    scrubbedCsv: serializeCsv([headers, ...scrubbedRows], options.neutralizeFormulas !== false),
    totalCellsScrubbed,
    totalFindings: allFindings.length,
    columnSummaries,
    vault: Array.from(globalVault.values()),
    findings: allFindings,
  };
}

export interface AuditEntityRecord {
  token: string;
  ruleId: string;
  ruleName: string;
  category: RuleCategory;
  severity: Severity;
  occurrences: number;
  frameworks: ComplianceFramework[];
  fingerprint: string;
}

export interface BuiltAuditReport {
  schema: 'cloakline.audit.v2';
  sessionId: string;
  generatedAt: string;
  sourceLabel: string;
  mode: RedactionMode;
  fingerprintAlgorithm: 'SHA-256 (256-bit full digest, per-report 256-bit random salt discarded after generation)';
  scopeDisclaimer: string;
  rulesApplied: string[];
  summary: RedactionStats;
  entities: AuditEntityRecord[];
  markdown: string;
  json: string;
}

const AUDIT_SCOPE_DISCLAIMER =
  'This sanitization record documents detection rules applied and non-reversible processing evidence for data handling. Generating this record does not certify GDPR, SOC 2, PCI-DSS, or HIPAA compliance, nor does it prove that sharing the original input was authorized.';

/**
 * Generates a zero-leak Sanitization Evidence Record with full 256-bit per-report randomly salted SHA-256 fingerprints.
 * The random 256-bit salt is discarded immediately so fingerprints cannot be brute-forced or correlated across runs.
 */
export async function buildSaltedAuditReport(
  result: RedactionResult,
  meta: { sourceLabel: string; timestampIso: string; activeRuleIds?: string[] },
): Promise<BuiltAuditReport> {
  const ephemeralSalt = generateRandomSaltHex(32);

  const entities: AuditEntityRecord[] = await Promise.all(
    result.vault.map(async (entry) => ({
      token: entry.token,
      ruleId: entry.ruleId,
      ruleName: entry.ruleName,
      category: entry.category,
      severity: entry.severity,
      occurrences: entry.count,
      frameworks: [...entry.frameworks],
      fingerprint: await sha256SaltedFingerprint(entry.original, ephemeralSalt),
    })),
  );

  const rulesApplied =
    meta.activeRuleIds ?? Array.from(new Set(result.findings.map((f) => f.ruleId)));

  const lines: string[] = [
    '# Cloakline Sanitization Evidence Record',
    '',
    `- **Session ID:** \`${result.sessionId}\``,
    `- **Generated (UTC):** ${meta.timestampIso}`,
    `- **Source Context:** ${meta.sourceLabel}`,
    `- **Redaction Mode:** ${result.mode}`,
    `- **Active Rules Applied:** ${rulesApplied.length}`,
    `- **Total Sensitive Matches Scrubbed:** ${result.stats.totalFindings}`,
    `- **Unique Protected Entities:** ${result.stats.uniqueValues}`,
    `- **Fingerprint Algorithm:** SHA-256 (full 256-bit digest with ephemeral 256-bit random salt, discarded)`,
    `- **Raw Secrets or Vault Mappings Included:** None`,
    '',
    `> **Scope Notice:** ${AUDIT_SCOPE_DISCLAIMER}`,
    '',
    '## Control Mapping (Reference Only — Not a Compliance Certification)',
    '',
    '| Framework | Reference Control | Matches Scrubbed |',
    '| :--- | :--- | ---: |',
    `| GDPR | Art. 32 Pseudonymization & Data Minimization | ${result.stats.byFramework.GDPR} |`,
    `| SOC 2 | CC6.1 Logical Access & Credential Hygiene | ${result.stats.byFramework.SOC2} |`,
    `| PCI-DSS | Req. 3.4 Render PAN / Financial Data Unreadable | ${result.stats.byFramework['PCI-DSS']} |`,
    `| HIPAA | 45 CFR 164.514(b) Safe Harbor De-Identification | ${result.stats.byFramework.HIPAA} |`,
    '',
    '## Rules Applied & Entity Evidence (Full 256-Bit Salted SHA-256)',
    '',
    '| Token | Detector Rule | Severity | Occurrences | Ephemeral Salted SHA-256 (256-bit) |',
    '| :--- | :--- | :--- | ---: | :--- |',
  ];

  if (entities.length === 0) {
    lines.push('| None | No sensitive entities detected | Clean | 0 | n/a |');
  } else {
    for (const entity of entities) {
      lines.push(
        `| \`${entity.token}\` | ${entity.ruleName} | ${entity.severity} | ${entity.occurrences} | \`${entity.fingerprint}\` |`,
      );
    }
  }

  lines.push(
    '',
    '---',
    'Generated locally by Cloakline (MIT Open Source). Mapping vaults are excluded from this record.',
  );

  const payload = {
    schema: 'cloakline.audit.v2' as const,
    sessionId: result.sessionId,
    generatedAt: meta.timestampIso,
    sourceLabel: meta.sourceLabel,
    mode: result.mode,
    fingerprintAlgorithm:
      'SHA-256 (256-bit full digest, per-report 256-bit random salt discarded after generation)' as const,
    scopeDisclaimer: AUDIT_SCOPE_DISCLAIMER,
    rulesApplied,
    summary: result.stats,
    entities,
  };

  return {
    ...payload,
    markdown: lines.join('\n'),
    json: JSON.stringify(payload, null, 2),
  };
}
