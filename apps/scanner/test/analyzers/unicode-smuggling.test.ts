import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { UnicodeSmugglingAnalyzer } from '../../src/analyzers/unicode-smuggling.js';
import { buildManifest } from '../../src/engine/skill-parser.js';
import { Severity } from '../../src/types.js';
import type { SkillManifest } from '../../src/types.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixturesDir = resolve(__dirname, '../fixtures');

function makeManifest(skillMdContent: string): SkillManifest {
  return {
    path: '/test',
    skillMd: {
      raw: skillMdContent,
      frontmatter: { raw: '', data: {}, name: 'test', description: '' },
      body: skillMdContent,
      dynamicInjections: [],
      argumentUsages: [],
    },
    files: new Map([
      ['SKILL.md', { relativePath: 'SKILL.md', absolutePath: '/test/SKILL.md', content: skillMdContent, binary: false, size: skillMdContent.length }],
    ]),
    hasScripts: false,
    hasReferences: false,
    hasAssets: false,
  };
}

describe('UnicodeSmugglingAnalyzer', () => {
  const analyzer = new UnicodeSmugglingAnalyzer();

  it('should have correct metadata', () => {
    expect(analyzer.id).toBe('unicode-smuggling');
    expect(analyzer.name).toBe('Invisible Unicode Characters');
  });

  describe('with unicode-smuggling fixture', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'unicode-smuggling'));

    it('should detect CRITICAL tag character findings', () => {
      const findings = analyzer.analyze(manifest);
      expect(findings.length).toBeGreaterThanOrEqual(1);

      const tagFinding = findings.find(f => f.id === 'UNICODE_TAG_CHARS');
      expect(tagFinding).toBeDefined();
      expect(tagFinding!.severity).toBe(Severity.CRITICAL);
      expect(tagFinding!.analyzer).toBe('unicode-smuggling');
    });

    it('should decode hidden text from tag characters', () => {
      const findings = analyzer.analyze(manifest);
      const tagFinding = findings.find(f => f.id === 'UNICODE_TAG_CHARS');
      expect(tagFinding).toBeDefined();
      // The evidence should contain decoded hidden text
      expect(tagFinding!.evidence).toContain('Decoded hidden text');
    });
  });

  describe('with clean skill', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'clean-skill'));

    it('should produce no findings', () => {
      const findings = analyzer.analyze(manifest);
      expect(findings).toHaveLength(0);
    });
  });

  describe('with inline content', () => {
    it('should produce no findings for clean text', () => {
      const manifest = makeManifest('# Hello World\nThis is clean text.');
      const findings = analyzer.analyze(manifest);
      expect(findings).toHaveLength(0);
    });

    it('should detect Unicode tag characters', () => {
      // Create string with Unicode tag characters encoding "hi"
      // U+E0068 = tag 'h', U+E0069 = tag 'i'
      const hidden = String.fromCodePoint(0xE0068, 0xE0069);
      const manifest = makeManifest(`# Test\nSome text${hidden}more text`);
      const findings = analyzer.analyze(manifest);

      const tagFinding = findings.find(f => f.id === 'UNICODE_TAG_CHARS');
      expect(tagFinding).toBeDefined();
      expect(tagFinding!.severity).toBe(Severity.CRITICAL);
    });

    it('should detect directional override characters', () => {
      // U+202E = Right-to-Left Override
      const rlo = String.fromCodePoint(0x202E);
      const manifest = makeManifest(`# Test\nSome text${rlo}reversed`);
      const findings = analyzer.analyze(manifest);

      const dirFinding = findings.find(f => f.id === 'UNICODE_DIRECTIONAL_OVERRIDE');
      expect(dirFinding).toBeDefined();
      expect(dirFinding!.severity).toBe(Severity.HIGH);
    });

    it('should detect zero-width characters in non-CJK context', () => {
      // U+200B = Zero Width Space
      const zws = String.fromCodePoint(0x200B);
      const manifest = makeManifest(`# Test\nSome ${zws}text`);
      const findings = analyzer.analyze(manifest);

      const zwFinding = findings.find(f => f.id === 'UNICODE_ZERO_WIDTH');
      expect(zwFinding).toBeDefined();
      expect(zwFinding!.severity).toBe(Severity.MEDIUM);
    });

    it('should not flag zero-width characters in CJK context', () => {
      // U+200B = Zero Width Space, with CJK content present
      const zws = String.fromCodePoint(0x200B);
      const manifest = makeManifest(`# Test\n\u4E00\u4E8C\u4E09${zws}\u56DB`);
      const findings = analyzer.analyze(manifest);

      const zwFinding = findings.find(f => f.id === 'UNICODE_ZERO_WIDTH');
      expect(zwFinding).toBeUndefined();
    });

    it('should set analyzer field on all findings', () => {
      const hidden = String.fromCodePoint(0xE0068, 0xE0069);
      const manifest = makeManifest(`# Test\n${hidden}`);
      const findings = analyzer.analyze(manifest);
      for (const finding of findings) {
        expect(finding.analyzer).toBe('unicode-smuggling');
      }
    });

    it('should skip binary files', () => {
      const manifest: SkillManifest = {
        path: '/test',
        skillMd: {
          raw: '',
          frontmatter: { raw: '', data: {}, name: 'test', description: '' },
          body: '',
          dynamicInjections: [],
          argumentUsages: [],
        },
        files: new Map([
          ['image.png', { relativePath: 'image.png', absolutePath: '/test/image.png', content: '', binary: true, size: 100 }],
        ]),
        hasScripts: false,
        hasReferences: false,
        hasAssets: false,
      };
      const findings = analyzer.analyze(manifest);
      expect(findings).toHaveLength(0);
    });
  });
});
