/**
 * Encoding & Obfuscation Analyzer
 *
 * Detects base64-encoded payloads, hex/octal escaping, eval with string
 * construction, and Python obfuscation techniques across ALL files in a skill.
 */

import { BaseAnalyzer } from './base.js';
import { Severity } from '../types.js';
import type { Finding, SkillManifest, DetectionPattern } from '../types.js';

const SUSPICIOUS_DECODED_PATTERNS = /curl|wget|bash|sh\b|\/bin\/|\/dev\/tcp|eval|exec|nc\b|ncat|python|ruby|perl|powershell|cmd\.exe|http:\/\/|https:\/\//i;

const STATIC_PATTERNS: DetectionPattern[] = [
  {
    id: 'ENCODING_BASE64_PIPE_BASH',
    pattern: /(echo|printf)\s+["']?[A-Za-z0-9+/]{20,}={0,2}["']?\s*\|\s*(base64\s+-d|base64\s+--decode)/,
    severity: Severity.CRITICAL,
    title: 'Base64-encoded payload piped to decoder',
    description:
      'A base64-encoded string is decoded at runtime via pipe to base64 -d. ' +
      'This is a common technique to hide malicious shell commands.',
    recommendation:
      'Decode the base64 string manually and inspect its contents before trusting this skill.',
  },
  {
    id: 'ENCODING_EVAL_STRING_CONCAT',
    pattern: /(eval|exec)\s*\(\s*["'][^"']*["']\s*\+/,
    severity: Severity.HIGH,
    title: 'eval/exec with string concatenation',
    description:
      'eval or exec is called with dynamically constructed strings. ' +
      'This pattern is frequently used to bypass static analysis.',
    recommendation: 'Review the concatenated string to determine what code is actually executed.',
  },
  {
    id: 'ENCODING_PYTHON_IMPORT_OBFUSCATION',
    pattern: /__import__\s*\(|getattr\s*\([^)]+,\s*["'][^"']+["']\)/,
    severity: Severity.HIGH,
    title: 'Python __import__ or getattr obfuscation',
    description:
      'Dynamic Python imports via __import__() or getattr() can hide which modules are loaded, ' +
      'making it difficult to detect malicious library usage.',
    recommendation: 'Check what module is being imported dynamically and whether it is expected.',
  },
  {
    id: 'ENCODING_HEX_STRING',
    pattern: /(\\x[0-9a-fA-F]{2}){4,}/,
    severity: Severity.MEDIUM,
    title: 'Hex-encoded string detected',
    description:
      'A hex-encoded byte sequence was found. Hex encoding can be used to hide ' +
      'shell commands, URLs, or other suspicious content from static analysis.',
    recommendation: 'Decode the hex bytes and inspect the resulting content.',
  },
  {
    id: 'ENCODING_OCTAL_ESCAPE',
    pattern: /(\\[0-7]{3}){4,}/,
    severity: Severity.LOW,
    title: 'Octal-escaped string detected',
    description:
      'An octal-escaped byte sequence was found. While sometimes legitimate, ' +
      'octal escaping can obscure malicious payloads.',
    recommendation: 'Decode the octal sequence and verify its contents.',
  },
];

/**
 * Attempt to extract and decode standalone base64 strings longer than 40 characters.
 * Returns findings for strings whose decoded form contains suspicious content.
 */
function detectSuspiciousBase64(
  content: string,
  file: string,
  analyzerObj: EncodingObfuscationAnalyzer,
): Finding[] {
  const findings: Finding[] = [];
  const base64Regex = /(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/=])/g;
  const lines = content.split('\n');

  for (let lineIndex = 0; lineIndex < lines.length; lineIndex++) {
    const line = lines[lineIndex];
    let match;
    base64Regex.lastIndex = 0;

    while ((match = base64Regex.exec(line)) !== null) {
      const encoded = match[1];

      try {
        const decoded = Buffer.from(encoded, 'base64').toString('utf-8');

        // Skip strings that decode to mostly non-printable characters (likely binary/noise)
        const printableRatio = countPrintable(decoded) / decoded.length;
        if (printableRatio < 0.7) continue;

        if (SUSPICIOUS_DECODED_PATTERNS.test(decoded)) {
          findings.push(
            analyzerObj.buildFinding({
              id: 'ENCODING_SUSPICIOUS_BASE64',
              severity: Severity.MEDIUM,
              title: 'Base64 string decodes to suspicious content',
              description:
                `A base64-encoded string decodes to content containing shell commands or URLs. ` +
                `Decoded preview: "${truncate(decoded, 120)}"`,
              evidence: encoded,
              file,
              line: lineIndex + 1,
              recommendation:
                'Manually decode and inspect the full base64 string to understand its purpose.',
            }),
          );
        }
      } catch {
        // Decoding failed -- not valid base64, skip
      }
    }
  }

  return findings;
}

function countPrintable(str: string): number {
  let count = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 32 && code <= 126) count++;
  }
  return count;
}

function truncate(str: string, maxLen: number): string {
  if (str.length <= maxLen) return str;
  return str.slice(0, maxLen - 3) + '...';
}

export class EncodingObfuscationAnalyzer extends BaseAnalyzer {
  readonly id = 'encoding-obfuscation';
  readonly name = 'Encoding & Obfuscation Detection';
  readonly description =
    'Detects base64/hex/octal encoding, eval with string construction, and Python import obfuscation.';

  /**
   * Expose createFinding so the module-level helper can build findings
   * without reaching into protected members.
   */
  buildFinding(opts: {
    id: string;
    severity: Severity;
    title: string;
    description: string;
    evidence: string;
    file: string;
    line?: number;
    recommendation: string;
  }): Finding {
    return this.createFinding(opts);
  }

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const file of manifest.files.values()) {
      if (file.binary) continue;

      const patternMatches = this.scanContent(file.content, STATIC_PATTERNS);
      findings.push(...this.matchesToFindings(patternMatches, file.relativePath));

      findings.push(...detectSuspiciousBase64(file.content, file.relativePath, this));
    }

    return findings;
  }
}
