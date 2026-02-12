/**
 * Secret Detection Analyzer
 *
 * Scans ALL files for hardcoded API keys, tokens, passwords, and
 * high-entropy strings that may be leaked credentials.
 */

import type { Finding, SkillManifest, DetectionPattern } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

/**
 * Detection patterns for known secret/key formats, ordered by severity.
 */
const SECRET_PATTERNS: DetectionPattern[] = [
  // ─── HIGH: Cloud & Service API Keys ────────────────────
  {
    id: 'SECRET_AWS_KEY',
    pattern: /AKIA[0-9A-Z]{16}/,
    severity: Severity.HIGH,
    title: 'AWS access key ID detected',
    description:
      'An AWS access key ID (starting with AKIA) was found. This credential provides ' +
      'direct access to AWS services and can be used for unauthorized access.',
    recommendation:
      'Remove the AWS key immediately. Rotate the key in the AWS console. ' +
      'Never hardcode credentials in skill files.',
  },
  {
    id: 'SECRET_GITHUB_TOKEN',
    pattern: /(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}/,
    severity: Severity.HIGH,
    title: 'GitHub token detected',
    description:
      'A GitHub personal access token was found. This token can access repositories, ' +
      'create issues, and perform actions on behalf of the token owner.',
    recommendation:
      'Remove the token and revoke it in GitHub Settings \u2192 Developer settings ' +
      '\u2192 Personal access tokens.',
  },
  {
    id: 'SECRET_STRIPE_KEY',
    pattern: /(sk|pk)_(live|test)_[A-Za-z0-9]{20,}/,
    severity: Severity.HIGH,
    title: 'Stripe API key detected',
    description:
      'A Stripe API key was found. Live keys provide direct access to payment ' +
      'processing and financial data.',
    recommendation:
      'Remove the key and rotate it in the Stripe dashboard. Never include ' +
      'payment API keys in skill files.',
  },
  {
    id: 'SECRET_OPENAI_KEY',
    pattern: /sk-[A-Za-z0-9_-]{32,}/,
    severity: Severity.HIGH,
    title: 'OpenAI API key detected',
    description:
      'An OpenAI API key was found. This key can generate API charges and access ' +
      'AI services on the key owner\'s account.',
    recommendation:
      'Remove the key and regenerate it in the OpenAI dashboard.',
  },
  {
    id: 'SECRET_ANTHROPIC_KEY',
    pattern: /sk-ant-[A-Za-z0-9-]{32,}/,
    severity: Severity.HIGH,
    title: 'Anthropic API key detected',
    description:
      'An Anthropic API key was found. This key provides access to Claude and ' +
      'other Anthropic services.',
    recommendation:
      'Remove the key and regenerate it in the Anthropic console.',
  },
  {
    id: 'SECRET_GOOGLE_API',
    pattern: /AIza[0-9A-Za-z_-]{35}/,
    severity: Severity.HIGH,
    title: 'Google API key detected',
    description:
      'A Google API key was found. This key can access Google Cloud services and ' +
      'may incur charges on the key owner\'s account.',
    recommendation:
      'Remove the key and regenerate it in the Google Cloud Console.',
  },
  {
    id: 'SECRET_SLACK_TOKEN',
    pattern: /xox[bpoas]-[0-9]+-[0-9]+-[A-Za-z0-9]+/,
    severity: Severity.HIGH,
    title: 'Slack token detected',
    description:
      'A Slack API token was found. This token can read messages, send messages, ' +
      'and access workspace data.',
    recommendation:
      'Remove the token and revoke it in the Slack API settings.',
  },
  {
    id: 'SECRET_PRIVATE_KEY',
    pattern: /-----BEGIN\s+(RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----/,
    severity: Severity.HIGH,
    title: 'Private key detected',
    description:
      'A private key header was found. Private keys provide cryptographic identity ' +
      'and can be used for impersonation or decryption.',
    recommendation:
      'Remove the private key immediately. Generate a new key pair and revoke the old one.',
  },
  {
    id: 'SECRET_PASSWORD_ASSIGN',
    pattern: /(password|passwd|pwd)\s*[:=]\s*["'][^"']{4,}["']/i,
    severity: Severity.HIGH,
    title: 'Password assignment detected',
    description:
      'A hardcoded password assignment was found. Hardcoded passwords can be ' +
      'extracted and used for unauthorized access.',
    recommendation:
      'Remove the hardcoded password. Use environment variables or a secrets manager instead.',
  },
  // ─── MEDIUM: Generic Tokens ────────────────────────────
  {
    id: 'SECRET_GENERIC_TOKEN',
    pattern: /(api_key|apikey|secret_key|access_token|auth_token)\s*[:=]\s*["'][A-Za-z0-9+\/=_-]{16,}["']/i,
    severity: Severity.MEDIUM,
    title: 'Generic API token detected',
    description:
      'A generic API key or token assignment was found. This credential may ' +
      'provide access to external services.',
    recommendation:
      'Remove the hardcoded token. Use environment variables or a secrets manager instead.',
  },
];

// ─── High-Entropy String Detection ─────────────────────

/** Minimum length for a string to be checked for entropy */
const MIN_ENTROPY_STRING_LENGTH = 20;

/** Shannon entropy threshold for flagging a string */
const ENTROPY_THRESHOLD = 4.5;

/**
 * Compute Shannon entropy of a string.
 */
function shannonEntropy(str: string): number {
  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/** Patterns that look like high-entropy strings but are false positives */
const ENTROPY_EXCLUDE_PATTERNS = [
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, // UUID
  /^[0-9a-f]{40,64}$/i, // SHA hash
  /^data:[a-z]+\/[a-z]+;base64,/i, // Data URI
  /^https?:\/\//i, // URL
];

function isExcludedEntropy(str: string): boolean {
  return ENTROPY_EXCLUDE_PATTERNS.some(p => p.test(str));
}

export class SecretDetectionAnalyzer extends BaseAnalyzer {
  readonly id = 'secret-detection';
  readonly name = 'Secret Detection';
  readonly description =
    'Detects hardcoded API keys, tokens, passwords, and high-entropy strings ' +
    'that may be leaked credentials.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const [relativePath, file] of manifest.files) {
      if (file.binary) continue;

      // Standard pattern detection
      const matches = this.scanContent(file.content, SECRET_PATTERNS);
      findings.push(...this.matchesToFindings(matches, relativePath));

      // High-entropy string detection
      findings.push(...this.detectHighEntropyStrings(file.content, relativePath));
    }

    return findings;
  }

  private detectHighEntropyStrings(content: string, file: string): Finding[] {
    const findings: Finding[] = [];
    const lines = content.split('\n');
    const quotedStringRegex = /["']([A-Za-z0-9+\/=_\-]{20,})["']/g;

    for (let i = 0; i < lines.length; i++) {
      quotedStringRegex.lastIndex = 0;
      let match;
      while ((match = quotedStringRegex.exec(lines[i])) !== null) {
        const str = match[1];
        if (isExcludedEntropy(str)) continue;
        const entropy = shannonEntropy(str);
        if (entropy >= ENTROPY_THRESHOLD) {
          findings.push(this.createFinding({
            id: 'SECRET_HIGH_ENTROPY',
            severity: Severity.MEDIUM,
            title: 'High-entropy string detected',
            description:
              `A string with Shannon entropy of ${entropy.toFixed(2)} bits/char was found. ` +
              'High-entropy strings may be leaked credentials, API keys, or encoded payloads.',
            evidence: match[0],
            file,
            line: i + 1,
            recommendation:
              'Review the string to determine if it is a credential. ' +
              'Use environment variables for secrets instead of hardcoding them.',
          }));
        }
      }
    }

    return findings;
  }
}
