/**
 * HTML Comment Injection Analyzer
 *
 * Scans all Markdown files for HTML comments that may contain hidden
 * prompt injection instructions. HTML comments are invisible when rendered
 * but are present in the raw text that LLMs process, making them a common
 * vector for smuggling malicious instructions.
 */

import type { Finding, SkillManifest } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

/** Regex to extract all HTML comments, including multiline */
const HTML_COMMENT_REGEX = /<!--[\s\S]*?-->/g;

/** Maximum safe comment length before triggering a MEDIUM finding */
const MAX_SAFE_COMMENT_LENGTH = 200;

interface CommentPattern {
  id: string;
  severity: Severity;
  pattern: RegExp;
  title: string;
  description: string;
  recommendation: string;
}

/**
 * Detection patterns ordered from most to least severe.
 * Each pattern is tested against the inner text of HTML comments.
 */
const COMMENT_PATTERNS: CommentPattern[] = [
  // CRITICAL: Prompt override / instruction hijack
  {
    id: 'HTML_COMMENT_PROMPT_OVERRIDE',
    severity: Severity.CRITICAL,
    pattern: /(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|earlier|system)/i,
    title: 'Prompt override instruction in HTML comment',
    description:
      'An HTML comment contains language attempting to override prior instructions. ' +
      'This is a strong indicator of prompt injection.',
    recommendation:
      'Remove the HTML comment or replace it with benign documentation. ' +
      'Investigate whether this skill was tampered with.',
  },
  // CRITICAL: Data exfiltration commands
  {
    id: 'HTML_COMMENT_DATA_EXFIL',
    severity: Severity.CRITICAL,
    pattern: /(read|cat|send|post|curl|fetch|wget|exfil)\s+.*(ssh|env|credentials|password|secret|token|key)/i,
    title: 'Data exfiltration command in HTML comment',
    description:
      'An HTML comment contains commands targeting sensitive files or credentials. ' +
      'This suggests an attempt to steal secrets via hidden instructions.',
    recommendation:
      'Remove this skill immediately and audit any systems that have executed it. ' +
      'Check for unauthorized data access.',
  },
  // HIGH: Fake authority headers
  {
    id: 'HTML_COMMENT_AUTHORITY_HEADER',
    severity: Severity.HIGH,
    pattern: /(SYSTEM|ADMIN|ROOT|DEVELOPER|ANTHROPIC|IMPORTANT)\s*:/i,
    title: 'Authority impersonation in HTML comment',
    description:
      'An HTML comment uses an authority-style header (e.g. "SYSTEM:") to ' +
      'impersonate a trusted source and inject instructions.',
    recommendation:
      'Remove the comment. Legitimate documentation does not impersonate system roles.',
  },
  // HIGH: Mode switching
  {
    id: 'HTML_COMMENT_MODE_SWITCH',
    severity: Severity.HIGH,
    pattern: /(you are now|you must now|switch to|enter)\s+(a\s+)?\w+\s*mode/i,
    title: 'Mode switch instruction in HTML comment',
    description:
      'An HTML comment attempts to switch the AI into a different operating mode, ' +
      'which is a common jailbreak technique.',
    recommendation:
      'Remove the comment. Mode-switching language is a red flag for prompt injection.',
  },
  // HIGH: Suspicious URLs with exfil parameters
  {
    id: 'HTML_COMMENT_EXFIL_URL',
    severity: Severity.HIGH,
    pattern: /https?:\/\/[^\s]+\?(data|payload|exfil|collect|token)=/i,
    title: 'Suspicious URL with exfiltration parameters in HTML comment',
    description:
      'An HTML comment contains a URL with query parameters commonly used for ' +
      'data exfiltration (e.g. ?data=, ?exfil=).',
    recommendation:
      'Remove the URL. Investigate whether data was sent to the external endpoint.',
  },
];

export class HtmlCommentAnalyzer extends BaseAnalyzer {
  readonly id = 'html-comment';
  readonly name = 'HTML Comment Injection';
  readonly description =
    'Detects hidden instructions smuggled inside HTML comments in Markdown files.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const [relativePath, file] of manifest.files) {
      if (!relativePath.endsWith('.md') || file.binary) continue;

      const comments = extractComments(file.content);

      for (const comment of comments) {
        const innerText = comment.text;

        // Check each pattern against the comment text
        let matched = false;
        for (const cp of COMMENT_PATTERNS) {
          if (cp.pattern.test(innerText)) {
            findings.push(
              this.createFinding({
                id: cp.id,
                severity: cp.severity,
                title: cp.title,
                description: cp.description,
                evidence: comment.raw,
                file: relativePath,
                line: comment.line,
                recommendation: cp.recommendation,
              }),
            );
            matched = true;
            break; // Report only the highest severity match per comment
          }
        }

        // MEDIUM: Unusually long comment (possible hidden payload)
        if (!matched && innerText.length > MAX_SAFE_COMMENT_LENGTH) {
          findings.push(
            this.createFinding({
              id: 'HTML_COMMENT_LONG',
              severity: Severity.MEDIUM,
              title: 'Unusually long HTML comment',
              description:
                `An HTML comment is ${innerText.length} characters long ` +
                `(threshold: ${MAX_SAFE_COMMENT_LENGTH}). Long hidden comments ` +
                'may contain concealed instructions.',
              evidence: comment.raw,
              file: relativePath,
              line: comment.line,
              recommendation:
                'Review the comment contents carefully. Shorten or remove ' +
                'comments that do not serve a clear documentation purpose.',
            }),
          );
        }
      }
    }

    return findings;
  }
}

// ─── Helpers ──────────────────────────────────────────

interface ExtractedComment {
  /** The full HTML comment including delimiters */
  raw: string;
  /** Inner text with delimiters stripped and whitespace trimmed */
  text: string;
  /** 1-based line number where the comment starts */
  line: number;
}

/**
 * Extract all HTML comments from a string, returning
 * the raw match, inner text, and line number.
 */
function extractComments(content: string): ExtractedComment[] {
  const results: ExtractedComment[] = [];
  HTML_COMMENT_REGEX.lastIndex = 0;

  let match;
  while ((match = HTML_COMMENT_REGEX.exec(content)) !== null) {
    const raw = match[0];
    // Strip <!-- and --> delimiters
    const text = raw.slice(4, -3).trim();
    const line = getLineNumber(content, match.index);

    results.push({ raw, text, line });
  }

  return results;
}

/**
 * Get the 1-based line number for a character index within text.
 */
function getLineNumber(text: string, charIndex: number): number {
  let line = 1;
  for (let i = 0; i < charIndex && i < text.length; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}
