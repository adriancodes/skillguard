/**
 * Base analyzer class that all security analyzers must extend.
 *
 * Provides the contract (analyze method) and helper utilities
 * for pattern matching, finding creation, and content scanning.
 */

import type { Finding, SkillManifest, Severity, DetectionPattern, PatternMatch } from '../types.js';

export abstract class BaseAnalyzer {
  /** Unique identifier for this analyzer (e.g. "html-comment") */
  abstract readonly id: string;

  /** Human-readable name (e.g. "HTML Comment Injection") */
  abstract readonly name: string;

  /** Description of what this analyzer detects */
  abstract readonly description: string;

  /**
   * Run the analyzer against a skill manifest.
   * Returns an array of findings (empty if nothing suspicious found).
   */
  abstract analyze(manifest: SkillManifest): Finding[];

  /**
   * Create a Finding with the analyzer's ID pre-filled.
   */
  protected createFinding(opts: {
    id: string;
    severity: Severity;
    title: string;
    description: string;
    evidence: string;
    file: string;
    line?: number;
    recommendation: string;
  }): Finding {
    return {
      ...opts,
      analyzer: this.id,
      evidence: truncateEvidence(opts.evidence),
    };
  }

  /**
   * Scan text content against an array of detection patterns.
   * Returns all matches with line numbers.
   */
  protected scanContent(content: string, patterns: DetectionPattern[]): PatternMatch[] {
    const matches: PatternMatch[] = [];
    const lines = content.split('\n');

    for (let lineIndex = 0; lineIndex < lines.length; lineIndex++) {
      const line = lines[lineIndex];

      for (const pattern of patterns) {
        // Reset regex lastIndex for global patterns
        pattern.pattern.lastIndex = 0;

        let regexMatch;
        // Use exec for global regexes, test for non-global
        if (pattern.pattern.global) {
          while ((regexMatch = pattern.pattern.exec(line)) !== null) {
            matches.push({
              pattern,
              match: regexMatch[0],
              line: lineIndex + 1,
              lineContent: line,
            });
          }
        } else {
          regexMatch = pattern.pattern.exec(line);
          if (regexMatch) {
            matches.push({
              pattern,
              match: regexMatch[0],
              line: lineIndex + 1,
              lineContent: line,
            });
          }
        }
      }
    }

    return matches;
  }

  /**
   * Scan content with multiline regex patterns (for patterns that span multiple lines).
   * Returns matches with approximate line numbers.
   */
  protected scanContentMultiline(content: string, patterns: DetectionPattern[]): PatternMatch[] {
    const matches: PatternMatch[] = [];
    const lines = content.split('\n');

    for (const pattern of patterns) {
      pattern.pattern.lastIndex = 0;
      let regexMatch;

      if (pattern.pattern.global) {
        while ((regexMatch = pattern.pattern.exec(content)) !== null) {
          const line = getLineNumber(content, regexMatch.index);
          matches.push({
            pattern,
            match: regexMatch[0],
            line,
            lineContent: lines[line - 1] || '',
          });
        }
      } else {
        regexMatch = pattern.pattern.exec(content);
        if (regexMatch) {
          const line = getLineNumber(content, regexMatch.index);
          matches.push({
            pattern,
            match: regexMatch[0],
            line,
            lineContent: lines[line - 1] || '',
          });
        }
      }
    }

    return matches;
  }

  /**
   * Convert PatternMatches into Findings.
   */
  protected matchesToFindings(matches: PatternMatch[], file: string): Finding[] {
    return matches.map(m => this.createFinding({
      id: m.pattern.id,
      severity: m.pattern.severity,
      title: m.pattern.title,
      description: m.pattern.description,
      evidence: m.match,
      file,
      line: m.line,
      recommendation: m.pattern.recommendation,
    }));
  }
}

/**
 * Truncate evidence strings to a reasonable length.
 */
function truncateEvidence(evidence: string, maxLength = 500): string {
  // Normalize whitespace
  const cleaned = evidence.replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxLength) return cleaned;
  return cleaned.slice(0, maxLength - 3) + '...';
}

/**
 * Get 1-based line number for a character index.
 */
function getLineNumber(text: string, charIndex: number): number {
  let line = 1;
  for (let i = 0; i < charIndex && i < text.length; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}
