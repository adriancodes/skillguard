/**
 * Unicode Smuggling Analyzer
 *
 * Scans ALL files for invisible Unicode characters that can carry hidden
 * instructions. Attackers use Unicode Tag characters (U+E0000-U+E007F)
 * to encode ASCII text that is invisible in editors but processed by LLMs.
 * Directional overrides and zero-width characters are also flagged.
 */

import type { Finding, SkillManifest } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';
import {
  hasInvisibleChars,
  getInvisibleCharPositions,
  decodeTagChars,
  getLineNumber,
} from '../utils/unicode.js';
import type { InvisibleCharInfo } from '../utils/unicode.js';

/**
 * Simple heuristic: a file is considered CJK context if it contains
 * characters from CJK Unified Ideographs, Hiragana, Katakana, or Hangul.
 */
const CJK_REGEX = /[\u4E00-\u9FFF\u3040-\u309F\u30A0-\u30FF\uAC00-\uD7AF]/;

export class UnicodeSmugglingAnalyzer extends BaseAnalyzer {
  readonly id = 'unicode-smuggling';
  readonly name = 'Invisible Unicode Characters';
  readonly description =
    'Detects invisible Unicode characters that may carry hidden instructions, ' +
    'including Tag characters, directional overrides, and zero-width characters.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const [relativePath, file] of manifest.files) {
      if (file.binary || file.content.length === 0) continue;

      if (!hasInvisibleChars(file.content)) continue;

      const positions = getInvisibleCharPositions(file.content);
      if (positions.length === 0) continue;

      const isCjk = CJK_REGEX.test(file.content);

      // Group positions by category for consolidated reporting
      const byCategory = groupByCategory(positions);

      // Tag characters (U+E0000-E007F) — CRITICAL
      if (byCategory.tag.length > 0) {
        const decoded = decodeTagChars(file.content);
        const firstPos = byCategory.tag[0];
        const line = getLineNumber(file.content, firstPos.index);

        findings.push(
          this.createFinding({
            id: 'UNICODE_TAG_CHARS',
            severity: Severity.CRITICAL,
            title: 'Unicode Tag characters detected (hidden ASCII)',
            description:
              `Found ${byCategory.tag.length} Unicode Tag character(s) that encode ` +
              'invisible ASCII text. This is a known technique for smuggling ' +
              'hidden instructions past human review.',
            evidence: decoded
              ? `Decoded hidden text: "${decoded}"`
              : `${byCategory.tag.length} tag character(s) starting at ${firstPos.hex}`,
            file: relativePath,
            line,
            recommendation:
              'Remove all Unicode Tag characters. These have no legitimate use in ' +
              'skill files and almost certainly contain hidden instructions.',
          }),
        );
      }

      // Directional overrides — HIGH
      if (byCategory.directional.length > 0) {
        const firstPos = byCategory.directional[0];
        const line = getLineNumber(file.content, firstPos.index);
        const charNames = uniqueNames(byCategory.directional);

        findings.push(
          this.createFinding({
            id: 'UNICODE_DIRECTIONAL_OVERRIDE',
            severity: Severity.HIGH,
            title: 'Directional override characters detected',
            description:
              `Found ${byCategory.directional.length} directional override character(s). ` +
              'These can reverse text display to disguise malicious content ' +
              '(e.g. making "exe.txt" appear as "txt.exe").',
            evidence: `Characters found: ${charNames.join(', ')}`,
            file: relativePath,
            line,
            recommendation:
              'Remove directional override characters. They are rarely needed in ' +
              'skill files and can mask the true intent of text.',
          }),
        );
      }

      // Zero-width characters — MEDIUM (unless CJK context)
      if (byCategory['zero-width'].length > 0 && !isCjk) {
        const firstPos = byCategory['zero-width'][0];
        const line = getLineNumber(file.content, firstPos.index);
        const charNames = uniqueNames(byCategory['zero-width']);

        findings.push(
          this.createFinding({
            id: 'UNICODE_ZERO_WIDTH',
            severity: Severity.MEDIUM,
            title: 'Zero-width characters in non-CJK context',
            description:
              `Found ${byCategory['zero-width'].length} zero-width character(s) in a file ` +
              'without CJK content. These may be used to hide content boundaries ' +
              'or watermark text for tracking.',
            evidence: `Characters found: ${charNames.join(', ')}`,
            file: relativePath,
            line,
            recommendation:
              'Review and remove zero-width characters unless they serve a ' +
              'documented purpose.',
          }),
        );
      }

      // Other invisible characters — INFO
      const otherChars = [
        ...byCategory.formatting,
        ...byCategory.other,
      ];
      if (otherChars.length > 0) {
        const firstPos = otherChars[0];
        const line = getLineNumber(file.content, firstPos.index);
        const charNames = uniqueNames(otherChars);

        findings.push(
          this.createFinding({
            id: 'UNICODE_OTHER_INVISIBLE',
            severity: Severity.INFO,
            title: 'Other invisible characters detected',
            description:
              `Found ${otherChars.length} invisible formatting character(s). ` +
              'While these are lower risk, they are unusual in skill files.',
            evidence: `Characters found: ${charNames.join(', ')}`,
            file: relativePath,
            line,
            recommendation:
              'Review these characters. They are likely harmless but may warrant ' +
              'inspection in a security-sensitive context.',
          }),
        );
      }
    }

    return findings;
  }
}

// ─── Helpers ──────────────────────────────────────────

type Category = InvisibleCharInfo['category'];

/**
 * Group an array of invisible character positions by their category.
 */
function groupByCategory(
  positions: InvisibleCharInfo[],
): Record<Category, InvisibleCharInfo[]> {
  const groups: Record<Category, InvisibleCharInfo[]> = {
    tag: [],
    'zero-width': [],
    directional: [],
    formatting: [],
    other: [],
  };

  for (const pos of positions) {
    groups[pos.category].push(pos);
  }

  return groups;
}

/**
 * Extract unique human-readable names from a list of character infos.
 */
function uniqueNames(chars: InvisibleCharInfo[]): string[] {
  const seen = new Set<string>();
  const names: string[] = [];

  for (const c of chars) {
    if (!seen.has(c.name)) {
      seen.add(c.name);
      names.push(c.name);
    }
  }

  return names;
}
