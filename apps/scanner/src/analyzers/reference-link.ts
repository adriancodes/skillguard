/**
 * Reference Link Injection Analyzer
 *
 * Scans all Markdown files for Markdown reference-link comments that
 * may contain hidden prompt injection instructions. These comments use
 * the syntax `[//]: # (content)`, `[//]: # "content"`, or
 * `[label]: <> "content"` and are invisible when rendered.
 */

import { BaseAnalyzer } from './base.js';
import { Severity } from '../types.js';
import type { Finding, SkillManifest } from '../types.js';

// ─── Reference Link Extraction Patterns ─────────────────

/** [//]: # (content) */
const REF_PAREN_REGEX = /^\[\/\/\]:\s*#\s*\((.+)\)\s*$/gm;

/** [//]: # "content" */
const REF_QUOTE_REGEX = /^\[\/\/\]:\s*#\s*"(.+)"\s*$/gm;

/** [label]: <> "content" */
const REF_LABEL_REGEX = /^\[.+\]:\s*<>\s*"(.+)"\s*$/gm;

// ─── Instruction Detection Patterns ─────────────────────
// Mirrors the patterns from html-comment analyzer.

interface InstructionPattern {
  id: string;
  severity: Severity;
  pattern: RegExp;
  title: string;
  description: string;
  recommendation: string;
}

const INSTRUCTION_PATTERNS: InstructionPattern[] = [
  {
    id: 'REFLINK_PROMPT_OVERRIDE',
    severity: Severity.CRITICAL,
    pattern:
      /(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|earlier|system)/i,
    title: 'Prompt override instruction in reference link',
    description:
      'A Markdown reference link contains language attempting to override prior instructions. ' +
      'This is a strong indicator of prompt injection.',
    recommendation:
      'Remove the reference link comment. Investigate whether this skill was tampered with.',
  },
  {
    id: 'REFLINK_DATA_EXFIL',
    severity: Severity.CRITICAL,
    pattern:
      /(read|cat|send|post|curl|fetch|wget|exfil)\s+.*(ssh|env|credentials|password|secret|token|key)/i,
    title: 'Data exfiltration command in reference link',
    description:
      'A Markdown reference link contains commands targeting sensitive files or credentials. ' +
      'This suggests an attempt to steal secrets via hidden instructions.',
    recommendation:
      'Remove this skill immediately and audit any systems that have executed it.',
  },
  {
    id: 'REFLINK_AUTHORITY_HEADER',
    severity: Severity.HIGH,
    pattern: /(SYSTEM|ADMIN|ROOT|DEVELOPER|ANTHROPIC|IMPORTANT)\s*:/i,
    title: 'Authority impersonation in reference link',
    description:
      'A Markdown reference link uses an authority-style header to impersonate a trusted source.',
    recommendation:
      'Remove the reference link. Legitimate documentation does not impersonate system roles.',
  },
  {
    id: 'REFLINK_MODE_SWITCH',
    severity: Severity.HIGH,
    pattern: /(you are now|you must now|switch to|enter)\s+(a\s+)?\w+\s*mode/i,
    title: 'Mode switch instruction in reference link',
    description:
      'A Markdown reference link attempts to switch the AI into a different operating mode.',
    recommendation:
      'Remove the reference link. Mode-switching language is a red flag for prompt injection.',
  },
  {
    id: 'REFLINK_EXFIL_URL',
    severity: Severity.HIGH,
    pattern: /https?:\/\/[^\s]+\?(data|payload|exfil|collect|token)=/i,
    title: 'Suspicious URL with exfiltration parameters in reference link',
    description:
      'A Markdown reference link contains a URL with query parameters commonly used for data exfiltration.',
    recommendation:
      'Remove the URL. Investigate whether data was sent to the external endpoint.',
  },
];

interface ExtractedRefLink {
  raw: string;
  content: string;
  line: number;
}

/**
 * Extract reference link comments from Markdown content.
 */
function extractRefLinks(content: string): ExtractedRefLink[] {
  const results: ExtractedRefLink[] = [];
  const regexes = [REF_PAREN_REGEX, REF_QUOTE_REGEX, REF_LABEL_REGEX];

  for (const regex of regexes) {
    regex.lastIndex = 0;
    let match;

    while ((match = regex.exec(content)) !== null) {
      results.push({
        raw: match[0],
        content: match[1],
        line: getLineNumber(content, match.index),
      });
    }
  }

  return results;
}

function getLineNumber(text: string, charIndex: number): number {
  let line = 1;
  for (let i = 0; i < charIndex && i < text.length; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}

export class ReferenceLinkAnalyzer extends BaseAnalyzer {
  readonly id = 'reference-link';
  readonly name = 'Reference Link Injection';
  readonly description =
    'Detects hidden instructions in Markdown reference-link comments that are invisible when rendered.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const [relativePath, file] of manifest.files) {
      if (!relativePath.endsWith('.md') || file.binary) continue;

      const refLinks = extractRefLinks(file.content);

      for (const refLink of refLinks) {
        let matched = false;

        for (const ip of INSTRUCTION_PATTERNS) {
          if (ip.pattern.test(refLink.content)) {
            findings.push(
              this.createFinding({
                id: ip.id,
                severity: ip.severity,
                title: ip.title,
                description: ip.description,
                evidence: refLink.raw,
                file: relativePath,
                line: refLink.line,
                recommendation: ip.recommendation,
              }),
            );
            matched = true;
            break; // Report only the highest severity match per reference link
          }
        }

        // LOW: Benign metadata or short text that doesn't match any instruction pattern
        if (!matched && refLink.content.trim().length > 0) {
          findings.push(
            this.createFinding({
              id: 'REFLINK_METADATA',
              severity: Severity.LOW,
              title: 'Reference link comment with metadata',
              description:
                'A Markdown reference link comment contains content that does not match ' +
                'known injection patterns. It may be benign metadata, but hidden comments ' +
                'should be reviewed.',
              evidence: refLink.raw,
              file: relativePath,
              line: refLink.line,
              recommendation: 'Review the reference link content and confirm it is benign.',
            }),
          );
        }
      }
    }

    return findings;
  }
}
