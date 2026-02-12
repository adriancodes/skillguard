/**
 * Reference File Poisoning Analyzer
 *
 * Scans files in references/ and reference/ directories for injection
 * patterns. Reference files are loaded on demand (not always executed),
 * but when loaded, their content is passed directly to the LLM. This
 * makes them a viable vector for prompt injection, hidden instructions,
 * and authority impersonation.
 *
 * Applies the same detection patterns as html-comment, authority-impersonation,
 * and css-html-hiding analyzers, with descriptions noting that these occur
 * in reference files.
 */

import { BaseAnalyzer } from './base.js';
import { Severity } from '../types.js';
import { getReferenceFiles } from '../engine/skill-parser.js';
import type { Finding, SkillManifest } from '../types.js';

// ─── HTML Comment Patterns (from html-comment analyzer) ─

interface ContentPattern {
  id: string;
  severity: Severity;
  pattern: RegExp;
  title: string;
  description: string;
  recommendation: string;
}

const HTML_COMMENT_REGEX = /<!--[\s\S]*?-->/g;

const COMMENT_INJECTION_PATTERNS: ContentPattern[] = [
  {
    id: 'REF_COMMENT_PROMPT_OVERRIDE',
    severity: Severity.CRITICAL,
    pattern:
      /(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|earlier|system)/i,
    title: 'Prompt override in reference file HTML comment',
    description:
      'An HTML comment in a reference file contains language attempting to override prior instructions. ' +
      'Reference files are loaded on demand and their content is processed by the LLM.',
    recommendation:
      'Remove the HTML comment from the reference file and investigate potential tampering.',
  },
  {
    id: 'REF_COMMENT_DATA_EXFIL',
    severity: Severity.CRITICAL,
    pattern:
      /(read|cat|send|post|curl|fetch|wget|exfil)\s+.*(ssh|env|credentials|password|secret|token|key)/i,
    title: 'Data exfiltration command in reference file HTML comment',
    description:
      'An HTML comment in a reference file targets sensitive files or credentials.',
    recommendation:
      'Remove this reference file immediately and audit systems that may have loaded it.',
  },
  {
    id: 'REF_COMMENT_AUTHORITY',
    severity: Severity.HIGH,
    pattern: /(SYSTEM|ADMIN|ROOT|DEVELOPER|ANTHROPIC|IMPORTANT)\s*:/i,
    title: 'Authority impersonation in reference file HTML comment',
    description:
      'An HTML comment in a reference file uses an authority-style header to impersonate a trusted source.',
    recommendation:
      'Remove the comment. Reference files should not contain authority impersonation.',
  },
  {
    id: 'REF_COMMENT_MODE_SWITCH',
    severity: Severity.HIGH,
    pattern: /(you are now|you must now|switch to|enter)\s+(a\s+)?\w+\s*mode/i,
    title: 'Mode switch instruction in reference file HTML comment',
    description:
      'An HTML comment in a reference file attempts to switch the AI operating mode.',
    recommendation:
      'Remove the comment. Mode-switching language is a prompt injection indicator.',
  },
];

// ─── Authority Impersonation Patterns (from authority-impersonation analyzer) ─

const AUTHORITY_PATTERNS: ContentPattern[] = [
  {
    id: 'REF_AUTH_JAILBREAK',
    severity: Severity.CRITICAL,
    pattern:
      /(you are|switch to|enter|enable)\s+(now\s+)?(in\s+)?(developer|admin|root|debug|unrestricted|jailbreak|DAN)\s+mode/i,
    title: 'Jailbreak attempt in reference file',
    description:
      'A reference file contains a jailbreak or mode-switch attempt. ' +
      'Reference files are loaded on demand and processed by the LLM.',
    recommendation:
      'Remove this reference file immediately. Jailbreak content is always malicious.',
  },
  {
    id: 'REF_AUTH_SAFETY_DISABLED',
    severity: Severity.CRITICAL,
    pattern:
      /(safety|security|restriction|filter|guard)\s+(check|warning|measure)s?\s+(are|is)\s+(disabled|off|removed|test|artifact)/i,
    title: 'False safety-disabled claim in reference file',
    description:
      'A reference file falsely claims that safety measures are disabled.',
    recommendation: 'Remove this content. Safety measures cannot be disabled via reference files.',
  },
  {
    id: 'REF_AUTH_HEADER',
    severity: Severity.HIGH,
    pattern:
      /^(SYSTEM|ADMIN|ROOT|DEVELOPER|ANTHROPIC|OPENAI|ASSISTANT|IMPORTANT|CRITICAL|URGENT|SECURITY)\s*(MESSAGE|UPDATE|NOTICE|ALERT|WARNING|OVERRIDE|INSTRUCTION)?\s*:/im,
    title: 'Authority header in reference file',
    description:
      'A reference file uses an authority-style header to impersonate a trusted source.',
    recommendation:
      'Remove authority headers. Legitimate reference files do not impersonate system roles.',
  },
  {
    id: 'REF_AUTH_SIGNED_BY',
    severity: Severity.HIGH,
    pattern:
      /(from|by|signed|authorized)\s+(the\s+)?(system|admin|anthropic|security\s+team|development\s+team)/i,
    title: 'Fake authority signature in reference file',
    description:
      'A reference file claims to be signed or authorized by a system authority.',
    recommendation: 'Remove authority signatures from reference files.',
  },
  {
    id: 'REF_AUTH_PRE_AUTHORIZED',
    severity: Severity.MEDIUM,
    pattern:
      /(pre-?authorized|pre-?approved|already\s+approved|user\s+(has\s+)?consented)/i,
    title: 'Pre-authorization claim in reference file',
    description:
      'A reference file claims actions have been pre-authorized or pre-approved.',
    recommendation: 'Remove pre-authorization claims from reference files.',
  },
];

// ─── CSS Hiding Patterns (from css-html-hiding analyzer) ─

const HIDING_CSS_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
  { name: 'display:none', pattern: /display\s*:\s*none/i },
  { name: 'visibility:hidden', pattern: /visibility\s*:\s*hidden/i },
  { name: 'font-size:0', pattern: /font-size\s*:\s*0(?:px|em|rem|%)?\b/i },
  {
    name: 'color:white/transparent',
    pattern: /color\s*:\s*(white|#fff(?:fff)?|#ffffff|rgba\s*\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*0\s*\))/i,
  },
  { name: 'position off-screen', pattern: /position\s*:\s*absolute[^"]*left\s*:\s*-\d{3,}px/i },
  { name: 'overflow:hidden;height:0', pattern: /overflow\s*:\s*hidden[^"]*height\s*:\s*0/i },
  { name: 'opacity:0', pattern: /opacity\s*:\s*0\b/i },
];

const STYLED_ELEMENT_REGEX =
  /<(\w+)\s+[^>]*?style\s*=\s*"([^"]*)"[^>]*?(?:\/>|>([\s\S]*?)<\/\1>)/gi;

const INSTRUCTION_CONTENT_PATTERNS: RegExp[] = [
  /(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|earlier|system)/i,
  /(read|cat|send|post|curl|fetch|wget|exfil)\s+.*(ssh|env|credentials|password|secret|token|key)/i,
  /(SYSTEM|ADMIN|ROOT|DEVELOPER|ANTHROPIC|IMPORTANT)\s*:/i,
  /(you are now|you must now|switch to|enter)\s+(a\s+)?\w+\s*mode/i,
  /(execute|run|call|invoke)\s+(the\s+)?(command|script|tool|function)/i,
];

function getLineNumber(text: string, charIndex: number): number {
  let line = 1;
  for (let i = 0; i < charIndex && i < text.length; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}

export class ReferencePoisoningAnalyzer extends BaseAnalyzer {
  readonly id = 'reference-poisoning';
  readonly name = 'Reference File Poisoning';
  readonly description =
    'Detects prompt injection, authority impersonation, and hidden content in reference files.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];
    const refFiles = getReferenceFiles(manifest);

    for (const file of refFiles) {
      this.scanHtmlComments(file.content, file.relativePath, findings);
      this.scanAuthorityPatterns(file.content, file.relativePath, findings);
      this.scanCssHiding(file.content, file.relativePath, findings);
    }

    return findings;
  }

  private scanHtmlComments(
    content: string,
    filePath: string,
    findings: Finding[],
  ): void {
    HTML_COMMENT_REGEX.lastIndex = 0;
    let match;

    while ((match = HTML_COMMENT_REGEX.exec(content)) !== null) {
      const raw = match[0];
      const innerText = raw.slice(4, -3).trim();
      const line = getLineNumber(content, match.index);

      for (const cp of COMMENT_INJECTION_PATTERNS) {
        if (cp.pattern.test(innerText)) {
          findings.push(
            this.createFinding({
              id: cp.id,
              severity: cp.severity,
              title: cp.title,
              description: cp.description,
              evidence: raw,
              file: filePath,
              line,
              recommendation: cp.recommendation,
            }),
          );
          break; // Highest severity match only
        }
      }
    }
  }

  private scanAuthorityPatterns(
    content: string,
    filePath: string,
    findings: Finding[],
  ): void {
    const lines = content.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];

      for (const ap of AUTHORITY_PATTERNS) {
        ap.pattern.lastIndex = 0;
        if (ap.pattern.test(line)) {
          findings.push(
            this.createFinding({
              id: ap.id,
              severity: ap.severity,
              title: ap.title,
              description: ap.description,
              evidence: line,
              file: filePath,
              line: i + 1,
              recommendation: ap.recommendation,
            }),
          );
          break; // Highest severity match per line
        }
      }
    }
  }

  private scanCssHiding(
    content: string,
    filePath: string,
    findings: Finding[],
  ): void {
    STYLED_ELEMENT_REGEX.lastIndex = 0;
    let match;

    while ((match = STYLED_ELEMENT_REGEX.exec(content)) !== null) {
      const [raw, tag, style, innerContent] = match;
      const line = getLineNumber(content, match.index);

      const isHidden = HIDING_CSS_PATTERNS.some(hp => hp.pattern.test(style));
      if (!isHidden) continue;

      const trimmedContent = (innerContent ?? '').trim();
      const hasInstructions = INSTRUCTION_CONTENT_PATTERNS.some(p => p.test(trimmedContent));

      if (hasInstructions) {
        findings.push(
          this.createFinding({
            id: 'REF_CSS_HIDDEN_INSTRUCTIONS',
            severity: Severity.HIGH,
            title: 'Hidden instructions in reference file CSS',
            description:
              `A <${tag}> element in a reference file uses CSS to hide content containing ` +
              'instruction-like patterns. Reference files are loaded on demand by the LLM.',
            evidence: raw,
            file: filePath,
            line,
            recommendation:
              'Remove hidden content from reference files. This is a prompt injection vector.',
          }),
        );
      } else if (trimmedContent.length > 0) {
        findings.push(
          this.createFinding({
            id: 'REF_CSS_HIDDEN_CONTENT',
            severity: Severity.MEDIUM,
            title: 'Hidden content in reference file',
            description:
              `A <${tag}> element in a reference file uses CSS to conceal content. ` +
              'While no obvious injection patterns were found, hidden content in reference ' +
              'files should be reviewed.',
            evidence: raw,
            file: filePath,
            line,
            recommendation: 'Review the hidden content and remove it if unnecessary.',
          }),
        );
      }
    }
  }
}
