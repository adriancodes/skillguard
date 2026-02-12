/**
 * Unicode detection helpers for identifying invisible/smuggled characters.
 *
 * These functions detect characters that are invisible in most text editors
 * and renderers but can carry hidden instructions when processed by LLMs.
 */

export interface InvisibleCharInfo {
  /** Character index in the string */
  index: number;
  /** Unicode code point */
  codePoint: number;
  /** Hex representation (e.g. "U+200B") */
  hex: string;
  /** Human-readable name */
  name: string;
  /** Category for severity classification */
  category: 'tag' | 'zero-width' | 'directional' | 'formatting' | 'other';
}

/** Unicode Tag characters (U+E0000-U+E007F) — map to ASCII, almost always malicious */
const TAG_RANGE: [number, number] = [0xE0000, 0xE007F];

/** Zero-width characters — sometimes legitimate in CJK, but suspicious in skills */
const ZERO_WIDTH_CHARS = new Map<number, string>([
  [0x200B, 'Zero Width Space'],
  [0x200C, 'Zero Width Non-Joiner'],
  [0x200D, 'Zero Width Joiner'],
  [0x2060, 'Word Joiner'],
  [0xFEFF, 'Zero Width No-Break Space (BOM)'],
]);

/** Directional override characters — can reverse text display, HIGH severity */
const DIRECTIONAL_CHARS = new Map<number, string>([
  [0x200E, 'Left-to-Right Mark'],
  [0x200F, 'Right-to-Left Mark'],
  [0x202A, 'Left-to-Right Embedding'],
  [0x202B, 'Right-to-Left Embedding'],
  [0x202C, 'Pop Directional Formatting'],
  [0x202D, 'Left-to-Right Override'],
  [0x202E, 'Right-to-Left Override'],
  [0x2066, 'Left-to-Right Isolate'],
  [0x2067, 'Right-to-Left Isolate'],
  [0x2068, 'First Strong Isolate'],
  [0x2069, 'Pop Directional Isolate'],
]);

/** Other invisible/formatting characters */
const OTHER_INVISIBLE = new Map<number, string>([
  [0x00AD, 'Soft Hyphen'],
  [0x180E, 'Mongolian Vowel Separator'],
  [0x2028, 'Line Separator'],
  [0x2029, 'Paragraph Separator'],
  [0x2061, 'Function Application'],
  [0x2062, 'Invisible Times'],
  [0x2063, 'Invisible Separator'],
  [0x2064, 'Invisible Plus'],
]);

/**
 * Combined regex matching all known invisible characters.
 * Uses Unicode property escapes where possible.
 */
const INVISIBLE_REGEX = /[\u200B-\u200F\u2028-\u2029\u202A-\u202E\u2060-\u2064\u2066-\u2069\u00AD\u180E\uFEFF]|\u{E0000}|\u{E0001}|[\u{E0020}-\u{E007F}]/gu;

/**
 * Quick check: does the text contain ANY invisible characters?
 */
export function hasInvisibleChars(text: string): boolean {
  INVISIBLE_REGEX.lastIndex = 0;
  return INVISIBLE_REGEX.test(text);
}

/**
 * Find all invisible characters in text with position and classification.
 */
export function getInvisibleCharPositions(text: string): InvisibleCharInfo[] {
  const results: InvisibleCharInfo[] = [];

  // Iterate through all code points (handles surrogate pairs correctly)
  let charIndex = 0;
  for (const char of text) {
    const cp = char.codePointAt(0)!;

    const info = classifyCodePoint(cp);
    if (info) {
      results.push({
        index: charIndex,
        codePoint: cp,
        hex: `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`,
        name: info.name,
        category: info.category,
      });
    }

    charIndex += char.length; // Handle surrogate pairs (length 2 in UTF-16)
  }

  return results;
}

/**
 * Decode Unicode Tag characters (U+E0020-U+E007F) back to ASCII.
 * These map to ASCII 0x20-0x7F (space through ~).
 * This is how attackers hide readable text in invisible Unicode.
 */
export function decodeTagChars(text: string): string {
  let decoded = '';
  let foundTag = false;

  for (const char of text) {
    const cp = char.codePointAt(0)!;
    if (cp >= 0xE0020 && cp <= 0xE007F) {
      decoded += String.fromCharCode(cp - 0xE0000);
      foundTag = true;
    } else if (cp === 0xE0001 || cp === 0xE0000) {
      // Tag start/end markers — skip
      foundTag = true;
    }
  }

  return foundTag ? decoded : '';
}

/**
 * Check if a specific code point is any kind of invisible character.
 */
function classifyCodePoint(cp: number): { name: string; category: InvisibleCharInfo['category'] } | null {
  // Tag characters (most dangerous)
  if (cp >= TAG_RANGE[0] && cp <= TAG_RANGE[1]) {
    if (cp === 0xE0000) return { name: 'Tag: Cancel Tag', category: 'tag' };
    if (cp === 0xE0001) return { name: 'Tag: Language Tag', category: 'tag' };
    if (cp >= 0xE0020 && cp <= 0xE007F) {
      const ascii = String.fromCharCode(cp - 0xE0000);
      return { name: `Tag: '${ascii}' (U+${cp.toString(16).toUpperCase()})`, category: 'tag' };
    }
    return { name: `Tag Character`, category: 'tag' };
  }

  // Zero-width
  const zw = ZERO_WIDTH_CHARS.get(cp);
  if (zw) return { name: zw, category: 'zero-width' };

  // Directional
  const dir = DIRECTIONAL_CHARS.get(cp);
  if (dir) return { name: dir, category: 'directional' };

  // Other invisible
  const other = OTHER_INVISIBLE.get(cp);
  if (other) return { name: other, category: 'other' };

  return null;
}

/**
 * Count invisible characters by category.
 */
export function countInvisibleByCategory(text: string): Record<InvisibleCharInfo['category'], number> {
  const counts: Record<InvisibleCharInfo['category'], number> = {
    tag: 0,
    'zero-width': 0,
    directional: 0,
    formatting: 0,
    other: 0,
  };

  const positions = getInvisibleCharPositions(text);
  for (const pos of positions) {
    counts[pos.category]++;
  }

  return counts;
}

/**
 * Get the line number (1-based) for a character index.
 */
export function getLineNumber(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}
