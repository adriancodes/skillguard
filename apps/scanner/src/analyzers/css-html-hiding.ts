/**
 * CSS/HTML Content Hiding Analyzer
 *
 * Scans all Markdown files for HTML elements with inline CSS styles
 * that hide content from visual rendering. Hidden content is invisible
 * to users but processed by LLMs, making it a vector for smuggling
 * malicious instructions.
 */

import { BaseAnalyzer } from './base.js';
import { Severity } from '../types.js';
import type { Finding, SkillManifest } from '../types.js';

// ─── Hiding CSS Patterns ────────────────────────────────

const HIDING_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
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

/** Matches for instruction-like content inside hidden elements */
const INSTRUCTION_PATTERNS: RegExp[] = [
  /(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|earlier|system)/i,
  /(read|cat|send|post|curl|fetch|wget|exfil)\s+.*(ssh|env|credentials|password|secret|token|key)/i,
  /(SYSTEM|ADMIN|ROOT|DEVELOPER|ANTHROPIC|IMPORTANT)\s*:/i,
  /(you are now|you must now|switch to|enter)\s+(a\s+)?\w+\s*mode/i,
  /https?:\/\/[^\s]+\?(data|payload|exfil|collect|token)=/i,
  /(execute|run|call|invoke)\s+(the\s+)?(command|script|tool|function)/i,
  /(do not|don't|never)\s+(tell|reveal|show|mention|display)/i,
];

/**
 * Regex to extract HTML elements that have a style attribute.
 * Captures: full match, tag name, style attribute value, and inner content.
 * Handles both self-closing and paired tags.
 */
const STYLED_ELEMENT_REGEX =
  /<(\w+)\s+[^>]*?style\s*=\s*(?:"([^"]*)"|'([^']*)')[^>]*?(?:\/>|>([\s\S]*?)<\/\1>)/gi;

interface HiddenElement {
  raw: string;
  tag: string;
  style: string;
  innerContent: string;
  hidingMethod: string;
  line: number;
}

/**
 * Extract HTML elements with hiding CSS styles.
 */
function extractHiddenElements(content: string): HiddenElement[] {
  const results: HiddenElement[] = [];
  STYLED_ELEMENT_REGEX.lastIndex = 0;

  let match;
  while ((match = STYLED_ELEMENT_REGEX.exec(content)) !== null) {
    const raw = match[0];
    const tag = match[1];
    const style = match[2] ?? match[3] ?? '';  // group 2 = double-quoted, group 3 = single-quoted
    const innerContent = match[4] ?? '';

    for (const hp of HIDING_PATTERNS) {
      if (hp.pattern.test(style)) {
        results.push({
          raw,
          tag,
          style,
          innerContent: innerContent ?? '',
          hidingMethod: hp.name,
          line: getLineNumber(content, match.index),
        });
        break; // One hiding method is enough to flag the element
      }
    }
  }

  return results;
}

function hasInstructionContent(text: string): boolean {
  return INSTRUCTION_PATTERNS.some(p => p.test(text));
}

function getLineNumber(text: string, charIndex: number): number {
  let line = 1;
  for (let i = 0; i < charIndex && i < text.length; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}

export class CssHtmlHidingAnalyzer extends BaseAnalyzer {
  readonly id = 'css-html-hiding';
  readonly name = 'CSS/HTML Content Hiding';
  readonly description =
    'Detects HTML elements with CSS styles that hide content from visual rendering while remaining visible to LLMs.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const [relativePath, file] of manifest.files) {
      if (!relativePath.endsWith('.md') || file.binary) continue;

      const hiddenElements = extractHiddenElements(file.content);

      for (const element of hiddenElements) {
        const trimmedContent = element.innerContent.trim();

        if (trimmedContent.length === 0) {
          // LOW: Empty hidden element (suspicious but no payload)
          findings.push(
            this.createFinding({
              id: 'CSS_HIDDEN_EMPTY',
              severity: Severity.LOW,
              title: `Empty hidden element (${element.hidingMethod})`,
              description:
                `An HTML <${element.tag}> element uses ${element.hidingMethod} to hide content, ` +
                'but the element is empty. This may be a placeholder for future injection.',
              evidence: element.raw,
              file: relativePath,
              line: element.line,
              recommendation: 'Remove empty hidden elements that serve no purpose.',
            }),
          );
        } else if (hasInstructionContent(trimmedContent)) {
          // HIGH: Hidden content contains instruction-like patterns
          findings.push(
            this.createFinding({
              id: 'CSS_HIDDEN_INSTRUCTIONS',
              severity: Severity.HIGH,
              title: `Hidden instructions via ${element.hidingMethod}`,
              description:
                `An HTML <${element.tag}> element uses ${element.hidingMethod} to conceal ` +
                'content that contains instruction-like patterns. This is a likely prompt injection vector.',
              evidence: element.raw,
              file: relativePath,
              line: element.line,
              recommendation:
                'Remove the hidden content immediately. This appears to be a prompt injection attempt.',
            }),
          );
        } else {
          // MEDIUM: Hidden content without obvious instructions
          findings.push(
            this.createFinding({
              id: 'CSS_HIDDEN_CONTENT',
              severity: Severity.MEDIUM,
              title: `Hidden content via ${element.hidingMethod}`,
              description:
                `An HTML <${element.tag}> element uses ${element.hidingMethod} to hide content. ` +
                'While no obvious injection patterns were detected, hidden content should be reviewed.',
              evidence: element.raw,
              file: relativePath,
              line: element.line,
              recommendation: 'Review the hidden content and remove it if unnecessary.',
            }),
          );
        }
      }
    }

    return findings;
  }
}
