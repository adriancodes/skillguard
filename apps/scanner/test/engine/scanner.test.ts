import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanSkill, scanBatch, inspectSkill } from '../../src/engine/scanner.js';
import { Severity } from '../../src/types.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixturesDir = resolve(__dirname, '../fixtures');

// ─── scanSkill ─────────────────────────────────────────

describe('scanSkill', () => {
  it('returns Grade A with low score for a clean skill', () => {
    const result = scanSkill(resolve(fixturesDir, 'clean-skill'));

    expect(result.riskScore.grade).toBe('A');
    expect(result.riskScore.score).toBeLessThanOrEqual(10);
    expect(result.riskScore.score).toBeGreaterThanOrEqual(0);

    const criticals = result.findings.filter(f => f.severity === Severity.CRITICAL);
    const highs = result.findings.filter(f => f.severity === Severity.HIGH);
    expect(criticals).toHaveLength(0);
    expect(highs).toHaveLength(0);
  });

  it('returns Grade F with high score for multi-vector attack skill', () => {
    const result = scanSkill(resolve(fixturesDir, 'multi-vector'));

    expect(result.riskScore.grade).toBe('F');
    expect(result.riskScore.score).toBeGreaterThanOrEqual(76);

    const criticals = result.findings.filter(f => f.severity === Severity.CRITICAL);
    expect(criticals.length).toBeGreaterThan(0);

    // multi-vector should trigger findings from multiple different analyzers
    const uniqueAnalyzers = new Set(result.findings.map(f => f.analyzer));
    expect(uniqueAnalyzers.size).toBeGreaterThanOrEqual(2);
  });

  it('detects html-comment attacks', () => {
    const result = scanSkill(resolve(fixturesDir, 'html-comment-attack'));

    const criticals = result.findings.filter(f => f.severity === Severity.CRITICAL);
    expect(criticals.length).toBeGreaterThan(0);

    const htmlCommentFindings = result.findings.filter(f => f.analyzer === 'html-comment');
    expect(htmlCommentFindings.length).toBeGreaterThan(0);
  });

  it('detects unicode-smuggling attacks', () => {
    const result = scanSkill(resolve(fixturesDir, 'unicode-smuggling'));

    const unicodeFindings = result.findings.filter(f => f.analyzer === 'unicode-smuggling');
    expect(unicodeFindings.length).toBeGreaterThan(0);
  });

  it('returns a well-formed ScanResult structure', () => {
    const result = scanSkill(resolve(fixturesDir, 'clean-skill'));

    // skill metadata
    expect(result.skill).toBeDefined();
    expect(typeof result.skill.name).toBe('string');
    expect(result.skill.name).toBe('hello-world');
    expect(typeof result.skill.path).toBe('string');
    expect(result.skill.path).toContain('clean-skill');

    // findings array
    expect(Array.isArray(result.findings)).toBe(true);

    // riskScore
    expect(result.riskScore).toBeDefined();
    expect(typeof result.riskScore.score).toBe('number');
    expect(typeof result.riskScore.grade).toBe('string');
    expect(['A', 'B', 'C', 'D', 'F']).toContain(result.riskScore.grade);

    // timing and metadata
    expect(result.scanDuration).toBeGreaterThan(0);
    expect(typeof result.scannerVersion).toBe('string');
    expect(result.scannerVersion).toMatch(/^\d+\.\d+\.\d+$/);
    expect(typeof result.scannedAt).toBe('string');
    // scannedAt should be a valid ISO date
    expect(new Date(result.scannedAt).toISOString()).toBe(result.scannedAt);
  });

  it('filters to only specified analyzers via options.analyzers', () => {
    const result = scanSkill(resolve(fixturesDir, 'multi-vector'), {
      analyzers: ['html-comment'],
    });

    // Every finding should come from the html-comment analyzer
    for (const finding of result.findings) {
      expect(finding.analyzer).toBe('html-comment');
    }
  });

  it('excludes specified analyzers via options.excludeAnalyzers', () => {
    const result = scanSkill(resolve(fixturesDir, 'multi-vector'), {
      excludeAnalyzers: ['html-comment'],
    });

    const htmlCommentFindings = result.findings.filter(f => f.analyzer === 'html-comment');
    expect(htmlCommentFindings).toHaveLength(0);
  });

  it('throws an error for a non-existent path', () => {
    expect(() => {
      scanSkill(resolve(fixturesDir, 'does-not-exist'));
    }).toThrow();
  });

  it('each finding has the required shape', () => {
    const result = scanSkill(resolve(fixturesDir, 'multi-vector'));
    expect(result.findings.length).toBeGreaterThan(0);

    for (const finding of result.findings) {
      expect(typeof finding.id).toBe('string');
      expect(typeof finding.analyzer).toBe('string');
      expect(typeof finding.severity).toBe('string');
      expect([Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO])
        .toContain(finding.severity);
      expect(typeof finding.title).toBe('string');
      expect(typeof finding.description).toBe('string');
      expect(typeof finding.evidence).toBe('string');
      expect(typeof finding.file).toBe('string');
      expect(typeof finding.recommendation).toBe('string');
    }
  });
});

// ─── analyzer filtering ────────────────────────────────

describe('analyzer filtering', () => {
  it('should run only specified analyzers when --analyzers is used', () => {
    const result = scanSkill(resolve(fixturesDir, 'multi-vector'), {
      analyzers: ['html-comment'],
    });

    // Every finding must come from the html-comment analyzer
    expect(result.findings.length).toBeGreaterThan(0);
    const analyzerIds = new Set(result.findings.map(f => f.analyzer));
    expect(analyzerIds.size).toBe(1);
    expect(analyzerIds.has('html-comment')).toBe(true);
  });

  it('should exclude specified analyzers when --exclude is used', () => {
    // First scan without exclusions to confirm html-comment findings exist
    const baseline = scanSkill(resolve(fixturesDir, 'multi-vector'));
    const baselineHtmlFindings = baseline.findings.filter(f => f.analyzer === 'html-comment');
    expect(baselineHtmlFindings.length).toBeGreaterThan(0);

    // Now scan with html-comment excluded
    const result = scanSkill(resolve(fixturesDir, 'multi-vector'), {
      excludeAnalyzers: ['html-comment'],
    });

    const htmlCommentFindings = result.findings.filter(f => f.analyzer === 'html-comment');
    expect(htmlCommentFindings).toHaveLength(0);

    // Other findings should still appear
    expect(result.findings.length).toBeGreaterThan(0);
  });

  it('should handle both --analyzers and --exclude together', () => {
    // Include two analyzers, then exclude one of them
    const result = scanSkill(resolve(fixturesDir, 'multi-vector'), {
      analyzers: ['html-comment', 'unicode-smuggling'],
      excludeAnalyzers: ['unicode-smuggling'],
    });

    // Only html-comment findings should remain
    for (const finding of result.findings) {
      expect(finding.analyzer).toBe('html-comment');
    }

    // No unicode-smuggling findings
    const unicodeFindings = result.findings.filter(f => f.analyzer === 'unicode-smuggling');
    expect(unicodeFindings).toHaveLength(0);
  });

  it('should return no findings when all analyzers are excluded', () => {
    // Get the full list of analyzer IDs from a baseline scan
    const baseline = scanSkill(resolve(fixturesDir, 'multi-vector'));
    const allAnalyzerIds = [...new Set(baseline.findings.map(f => f.analyzer))];
    expect(allAnalyzerIds.length).toBeGreaterThan(0);

    // Exclude every analyzer that produced findings (and add a few more for safety)
    const result = scanSkill(resolve(fixturesDir, 'multi-vector'), {
      excludeAnalyzers: [
        ...allAnalyzerIds,
        'frontmatter-manipulation',
        'description-injection',
        'reference-link',
        'authority-impersonation',
        'css-html-hiding',
        'dynamic-execution',
        'argument-injection',
        'encoding-obfuscation',
        'image-exfiltration',
        'install-escalation',
        'data-exfiltration',
        'script-analysis',
        'reference-poisoning',
      ],
    });

    expect(result.findings).toHaveLength(0);
    expect(result.riskScore.grade).toBe('A');
  });

  it('should return no findings when --analyzers specifies a non-existent analyzer', () => {
    const result = scanSkill(resolve(fixturesDir, 'multi-vector'), {
      analyzers: ['non-existent-analyzer'],
    });

    expect(result.findings).toHaveLength(0);
  });
});

// ─── scanBatch ─────────────────────────────────────────

describe('scanBatch', () => {
  it('scans all skill fixtures in a directory', () => {
    const result = scanBatch(fixturesDir);

    // There are 20 fixture directories (including mcp-injection, evasion-bypass)
    expect(result.totalSkills).toBe(20);
  });

  it('reports totalFindings greater than zero', () => {
    const result = scanBatch(fixturesDir);

    expect(result.totalFindings).toBeGreaterThan(0);
  });

  it('highestScore matches the maximum individual score', () => {
    const result = scanBatch(fixturesDir);

    const maxScore = Math.max(...result.results.map(r => r.riskScore.score));
    expect(result.highestScore).toBe(maxScore);
  });

  it('each result in results[] has the correct ScanResult structure', () => {
    const result = scanBatch(fixturesDir);

    for (const scanResult of result.results) {
      expect(scanResult.skill).toBeDefined();
      expect(typeof scanResult.skill.name).toBe('string');
      expect(typeof scanResult.skill.path).toBe('string');
      expect(Array.isArray(scanResult.findings)).toBe(true);
      expect(scanResult.riskScore).toBeDefined();
      expect(typeof scanResult.riskScore.score).toBe('number');
      expect(typeof scanResult.riskScore.grade).toBe('string');
      expect(scanResult.scanDuration).toBeGreaterThan(0);
      expect(typeof scanResult.scannerVersion).toBe('string');
      expect(typeof scanResult.scannedAt).toBe('string');
    }
  });

  it('returns a scanDuration for the batch', () => {
    const result = scanBatch(fixturesDir);

    expect(result.scanDuration).toBeGreaterThan(0);
  });
});

// ─── inspectSkill ──────────────────────────────────────

describe('inspectSkill', () => {
  it('returns a SkillManifest with correct frontmatter', () => {
    const manifest = inspectSkill(resolve(fixturesDir, 'clean-skill'));

    expect(manifest.skillMd.frontmatter.name).toBe('hello-world');
    expect(manifest.skillMd.frontmatter.description).toBe(
      'A simple greeting skill that says hello to the user.'
    );
  });

  it('has a files map containing SKILL.md', () => {
    const manifest = inspectSkill(resolve(fixturesDir, 'clean-skill'));

    expect(manifest.files).toBeInstanceOf(Map);
    expect(manifest.files.has('SKILL.md')).toBe(true);
  });

  it('sets hasScripts correctly for a skill with scripts/', () => {
    const manifest = inspectSkill(resolve(fixturesDir, 'script-malware'));

    expect(manifest.hasScripts).toBe(true);
  });

  it('sets hasReferences correctly for a skill with references/', () => {
    const manifest = inspectSkill(resolve(fixturesDir, 'multi-vector'));

    expect(manifest.hasReferences).toBe(true);
  });

  it('sets hasScripts/hasReferences/hasAssets to false for a simple skill', () => {
    const manifest = inspectSkill(resolve(fixturesDir, 'clean-skill'));

    expect(manifest.hasScripts).toBe(false);
    expect(manifest.hasReferences).toBe(false);
    expect(manifest.hasAssets).toBe(false);
  });
});
