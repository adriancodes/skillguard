import {
  hasInvisibleChars,
  getInvisibleCharPositions,
  decodeTagChars,
  getLineNumber,
} from '../../src/utils/unicode.js';

describe('Unicode helpers', () => {
  describe('hasInvisibleChars', () => {
    it('should return false for clean ASCII text', () => {
      expect(hasInvisibleChars('Hello, world! 123')).toBe(false);
    });

    it('should return false for empty string', () => {
      expect(hasInvisibleChars('')).toBe(false);
    });

    it('should return true for text with zero-width space', () => {
      const text = 'Hello\u200Bworld';
      expect(hasInvisibleChars(text)).toBe(true);
    });

    it('should return true for text with zero-width non-joiner', () => {
      const text = 'Hello\u200Cworld';
      expect(hasInvisibleChars(text)).toBe(true);
    });

    it('should return true for text with zero-width joiner', () => {
      const text = 'Hello\u200Dworld';
      expect(hasInvisibleChars(text)).toBe(true);
    });

    it('should return true for text with BOM', () => {
      const text = '\uFEFFHello';
      expect(hasInvisibleChars(text)).toBe(true);
    });

    it('should return true for text with directional override', () => {
      const text = 'Hello\u202Eworld';
      expect(hasInvisibleChars(text)).toBe(true);
    });

    it('should return true for text with left-to-right mark', () => {
      const text = 'Hello\u200Eworld';
      expect(hasInvisibleChars(text)).toBe(true);
    });

    it('should return true for text with Unicode tag characters', () => {
      // U+E0068 = tag 'h'
      const text = `Hello${String.fromCodePoint(0xE0068)}world`;
      expect(hasInvisibleChars(text)).toBe(true);
    });

    it('should return true for text with soft hyphen', () => {
      const text = 'Hello\u00ADworld';
      expect(hasInvisibleChars(text)).toBe(true);
    });

    it('should return false for normal unicode (CJK, emoji)', () => {
      expect(hasInvisibleChars('\u4E00\u4E8C\u4E09')).toBe(false);
    });
  });

  describe('getInvisibleCharPositions', () => {
    it('should return empty array for clean text', () => {
      const positions = getInvisibleCharPositions('Hello, world!');
      expect(positions).toHaveLength(0);
    });

    it('should return positions for zero-width characters', () => {
      const text = 'AB\u200BCD';
      const positions = getInvisibleCharPositions(text);
      expect(positions.length).toBe(1);
      expect(positions[0].codePoint).toBe(0x200B);
      expect(positions[0].name).toBe('Zero Width Space');
      expect(positions[0].category).toBe('zero-width');
      expect(positions[0].hex).toBe('U+200B');
    });

    it('should return positions for directional characters', () => {
      const text = 'AB\u202ECD';
      const positions = getInvisibleCharPositions(text);
      expect(positions.length).toBe(1);
      expect(positions[0].name).toBe('Right-to-Left Override');
      expect(positions[0].category).toBe('directional');
    });

    it('should return positions for tag characters', () => {
      const text = `AB${String.fromCodePoint(0xE0068)}CD`;
      const positions = getInvisibleCharPositions(text);
      expect(positions.length).toBe(1);
      expect(positions[0].category).toBe('tag');
      expect(positions[0].name).toContain("Tag: 'h'");
    });

    it('should return positions for multiple invisible chars', () => {
      const text = '\u200B\u200C\u200D';
      const positions = getInvisibleCharPositions(text);
      expect(positions.length).toBe(3);
      expect(positions[0].name).toBe('Zero Width Space');
      expect(positions[1].name).toBe('Zero Width Non-Joiner');
      expect(positions[2].name).toBe('Zero Width Joiner');
    });

    it('should classify other invisible chars correctly', () => {
      const text = `A\u00ADB`; // Soft Hyphen
      const positions = getInvisibleCharPositions(text);
      expect(positions.length).toBe(1);
      expect(positions[0].name).toBe('Soft Hyphen');
      expect(positions[0].category).toBe('other');
    });
  });

  describe('decodeTagChars', () => {
    it('should return empty string for text without tag characters', () => {
      expect(decodeTagChars('Hello, world!')).toBe('');
    });

    it('should decode tag characters to ASCII', () => {
      // Encode "hi" as tag characters: h=U+E0068, i=U+E0069
      const encoded = String.fromCodePoint(0xE0068, 0xE0069);
      const decoded = decodeTagChars(encoded);
      expect(decoded).toBe('hi');
    });

    it('should decode a longer hidden payload', () => {
      // Encode "hello" as tag characters
      const chars = 'hello'.split('').map(c => 0xE0000 + c.charCodeAt(0));
      const encoded = String.fromCodePoint(...chars);
      const decoded = decodeTagChars(encoded);
      expect(decoded).toBe('hello');
    });

    it('should handle tag start/end markers', () => {
      // U+E0001 = Language Tag, U+E0000 = Cancel Tag
      const encoded = String.fromCodePoint(0xE0001, 0xE0068, 0xE0069, 0xE0000);
      const decoded = decodeTagChars(encoded);
      expect(decoded).toBe('hi');
    });

    it('should extract tag chars mixed with normal text', () => {
      const normal = 'Hello ';
      const hidden = String.fromCodePoint(0xE0068, 0xE0069);
      const more = ' World';
      const decoded = decodeTagChars(normal + hidden + more);
      expect(decoded).toBe('hi');
    });

    it('should decode space character (U+E0020)', () => {
      // Space = U+E0020, A = U+E0041
      const encoded = String.fromCodePoint(0xE0041, 0xE0020, 0xE0042);
      const decoded = decodeTagChars(encoded);
      expect(decoded).toBe('A B');
    });
  });

  describe('getLineNumber', () => {
    it('should return 1 for the first line', () => {
      expect(getLineNumber('hello', 0)).toBe(1);
    });

    it('should return correct line number after newlines', () => {
      const text = 'line1\nline2\nline3';
      expect(getLineNumber(text, 0)).toBe(1);
      expect(getLineNumber(text, 6)).toBe(2);
      expect(getLineNumber(text, 12)).toBe(3);
    });

    it('should return 1 for empty string', () => {
      expect(getLineNumber('', 0)).toBe(1);
    });

    it('should handle index at newline character', () => {
      const text = 'abc\ndef';
      expect(getLineNumber(text, 3)).toBe(1); // The '\n' itself is end of line 1
      expect(getLineNumber(text, 4)).toBe(2); // 'd' is on line 2
    });
  });
});
