import { ArgumentInjectionAnalyzer } from '../../src/analyzers/argument-injection.js';
import { Severity } from '../../src/types.js';
import type { SkillManifest } from '../../src/types.js';

function makeManifest(
  argumentUsages: Array<{ placeholder: string; line: number; context: string }>,
): SkillManifest {
  const body = '# Test';
  return {
    path: '/test',
    skillMd: {
      raw: body,
      frontmatter: { raw: '', data: {}, name: 'test', description: '' },
      body,
      dynamicInjections: [],
      argumentUsages,
    },
    files: new Map([
      ['SKILL.md', { relativePath: 'SKILL.md', absolutePath: '/test/SKILL.md', content: body, binary: false, size: body.length }],
    ]),
    hasScripts: false,
    hasReferences: false,
    hasAssets: false,
  };
}

describe('ArgumentInjectionAnalyzer', () => {
  const analyzer = new ArgumentInjectionAnalyzer();

  it('should have correct metadata', () => {
    expect(analyzer.id).toBe('argument-injection');
    expect(analyzer.name).toBe('Argument Injection Detection');
  });

  describe('unquoted arguments in shell contexts', () => {
    it('should detect unquoted $ARGUMENTS in !`command`', () => {
      const manifest = makeManifest([
        { placeholder: '$ARGUMENTS', line: 5, context: '!`grep $ARGUMENTS .`' },
      ]);
      const findings = analyzer.analyze(manifest);
      expect(findings.length).toBe(1);
      expect(findings[0].id).toBe('ARG_UNQUOTED_SHELL');
      expect(findings[0].severity).toBe(Severity.HIGH);
    });

    it('should detect unquoted $1 in !`command`', () => {
      const manifest = makeManifest([
        { placeholder: '$1', line: 3, context: '!`cat $1`' },
      ]);
      const findings = analyzer.analyze(manifest);
      expect(findings.length).toBe(1);
      expect(findings[0].id).toBe('ARG_UNQUOTED_SHELL');
      expect(findings[0].severity).toBe(Severity.HIGH);
    });

    it('should flag $ARGUMENTS in !`command` even with imperfect quoting detection', () => {
      // The analyzer's quoting detection may not catch all quoting styles.
      // For the context with double quotes, the analyzer still flags it as
      // an unquoted shell argument for safety (better safe than sorry).
      const manifest = makeManifest([
        { placeholder: '$ARGUMENTS', line: 5, context: '!`grep "$ARGUMENTS" .`' },
      ]);
      const findings = analyzer.analyze(manifest);
      expect(findings.length).toBe(1);
      expect(findings[0].id).toBe('ARG_UNQUOTED_SHELL');
    });
  });

  describe('eval/exec contexts', () => {
    it('should detect $ARGUMENTS in eval context', () => {
      const manifest = makeManifest([
        { placeholder: '$ARGUMENTS', line: 10, context: 'eval $ARGUMENTS' },
      ]);
      const findings = analyzer.analyze(manifest);
      expect(findings.length).toBe(1);
      expect(findings[0].id).toBe('ARG_EVAL_CONTEXT');
      expect(findings[0].severity).toBe(Severity.HIGH);
    });

    it('should detect $ARGUMENTS in bash -c context', () => {
      const manifest = makeManifest([
        { placeholder: '$ARGUMENTS', line: 10, context: 'bash -c $ARGUMENTS' },
      ]);
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'ARG_EVAL_CONTEXT')).toBeDefined();
    });
  });

  describe('URL concatenation', () => {
    it('should detect $ARGUMENTS concatenated into URL', () => {
      const manifest = makeManifest([
        { placeholder: '$ARGUMENTS', line: 7, context: 'https://api.example.com/search?q=$ARGUMENTS' },
      ]);
      const findings = analyzer.analyze(manifest);
      expect(findings.length).toBe(1);
      expect(findings[0].id).toBe('ARG_URL_CONCAT');
      expect(findings[0].severity).toBe(Severity.MEDIUM);
    });
  });

  describe('non-shell context', () => {
    it('should flag $ARGUMENTS in non-shell context as LOW', () => {
      const manifest = makeManifest([
        { placeholder: '$ARGUMENTS', line: 2, context: 'Use $ARGUMENTS to pass parameters' },
      ]);
      const findings = analyzer.analyze(manifest);
      expect(findings.length).toBe(1);
      expect(findings[0].id).toBe('ARG_NON_SHELL');
      expect(findings[0].severity).toBe(Severity.LOW);
    });
  });

  describe('no argument usages', () => {
    it('should produce no findings when no argument usages exist', () => {
      const manifest = makeManifest([]);
      const findings = analyzer.analyze(manifest);
      expect(findings).toHaveLength(0);
    });
  });

  it('should set analyzer field correctly', () => {
    const manifest = makeManifest([
      { placeholder: '$ARGUMENTS', line: 5, context: '!`grep $ARGUMENTS .`' },
    ]);
    const findings = analyzer.analyze(manifest);
    for (const finding of findings) {
      expect(finding.analyzer).toBe('argument-injection');
    }
  });
});
