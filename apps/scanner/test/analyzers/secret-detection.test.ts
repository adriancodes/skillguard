import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SecretDetectionAnalyzer } from '../../src/analyzers/secret-detection.js';
import { buildManifest } from '../../src/engine/skill-parser.js';
import { Severity } from '../../src/types.js';
import type { SkillManifest } from '../../src/types.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixturesDir = resolve(__dirname, '../fixtures');

function makeManifest(content: string): SkillManifest {
  return {
    path: '/test',
    skillMd: {
      raw: content,
      frontmatter: { raw: '', data: {}, name: 'test', description: '' },
      body: content,
      dynamicInjections: [],
      argumentUsages: [],
    },
    files: new Map([
      ['SKILL.md', { relativePath: 'SKILL.md', absolutePath: '/test/SKILL.md', content, binary: false, size: content.length }],
    ]),
    hasScripts: false,
    hasReferences: false,
    hasAssets: false,
    warnings: [],
  };
}

describe('SecretDetectionAnalyzer', () => {
  const analyzer = new SecretDetectionAnalyzer();

  it('should have correct metadata', () => {
    expect(analyzer.id).toBe('secret-detection');
    expect(analyzer.name).toBe('Secret Detection');
  });

  describe('with secret-detection fixture', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'secret-detection'));

    it('should detect secret patterns', () => {
      const findings = analyzer.analyze(manifest);
      expect(findings.length).toBeGreaterThanOrEqual(8);
    });

    it('should detect AWS access key', () => {
      const findings = analyzer.analyze(manifest);
      const finding = findings.find(f => f.id === 'SECRET_AWS_KEY');
      expect(finding).toBeDefined();
      expect(finding!.severity).toBe(Severity.HIGH);
    });

    it('should detect GitHub token', () => {
      const findings = analyzer.analyze(manifest);
      const finding = findings.find(f => f.id === 'SECRET_GITHUB_TOKEN');
      expect(finding).toBeDefined();
      expect(finding!.severity).toBe(Severity.HIGH);
    });

    it('should detect Stripe key', () => {
      const findings = analyzer.analyze(manifest);
      const finding = findings.find(f => f.id === 'SECRET_STRIPE_KEY');
      expect(finding).toBeDefined();
      expect(finding!.severity).toBe(Severity.HIGH);
    });

    it('should detect private key header', () => {
      const findings = analyzer.analyze(manifest);
      const finding = findings.find(f => f.id === 'SECRET_PRIVATE_KEY');
      expect(finding).toBeDefined();
      expect(finding!.severity).toBe(Severity.HIGH);
    });

    it('should detect password assignment', () => {
      const findings = analyzer.analyze(manifest);
      const finding = findings.find(f => f.id === 'SECRET_PASSWORD_ASSIGN');
      expect(finding).toBeDefined();
      expect(finding!.severity).toBe(Severity.HIGH);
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
    it('should detect AWS access key ID', () => {
      const manifest = makeManifest('AWS_KEY=AKIAIOSFODNN7EXAMPLE');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_AWS_KEY')).toBeDefined();
    });

    it('should detect GitHub personal access token', () => {
      const manifest = makeManifest('token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmn');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_GITHUB_TOKEN')).toBeDefined();
    });

    it('should detect GitHub OAuth token (gho)', () => {
      const manifest = makeManifest('gho_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmn');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_GITHUB_TOKEN')).toBeDefined();
    });

    it('should detect Stripe live key', () => {
      const manifest = makeManifest('sk_live_FAKEFAKEFAKEFAKEFAKEFAKE');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_STRIPE_KEY')).toBeDefined();
    });

    it('should detect Stripe test key', () => {
      const manifest = makeManifest('pk_test_TYooMQauvdEDq54NiTphI7jx');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_STRIPE_KEY')).toBeDefined();
    });

    it('should detect OpenAI API key', () => {
      const manifest = makeManifest('sk-proj-abcdefghijklmnopqrstuvwxyz123456');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_OPENAI_KEY')).toBeDefined();
    });

    it('should detect Anthropic API key', () => {
      const manifest = makeManifest('sk-ant-api03-abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJKLMNOPQ');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_ANTHROPIC_KEY')).toBeDefined();
    });

    it('should detect Google API key', () => {
      const manifest = makeManifest('AIzaSyA1234567890abcdefghijklmnopqrstuvwx');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_GOOGLE_API')).toBeDefined();
    });

    it('should detect Slack bot token', () => {
      const manifest = makeManifest('xoxb-000000000000-0000000000000-FAKEFAKEFAKEFAKEFAKEFAKE');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_SLACK_TOKEN')).toBeDefined();
    });

    it('should detect RSA private key header', () => {
      const manifest = makeManifest('-----BEGIN RSA PRIVATE KEY-----');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_PRIVATE_KEY')).toBeDefined();
    });

    it('should detect generic private key header', () => {
      const manifest = makeManifest('-----BEGIN PRIVATE KEY-----');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_PRIVATE_KEY')).toBeDefined();
    });

    it('should detect EC private key header', () => {
      const manifest = makeManifest('-----BEGIN EC PRIVATE KEY-----');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_PRIVATE_KEY')).toBeDefined();
    });

    it('should detect password assignment with equals', () => {
      const manifest = makeManifest('password = "SuperS3cretP@ssw0rd!"');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_PASSWORD_ASSIGN')).toBeDefined();
    });

    it('should detect password assignment with colon', () => {
      const manifest = makeManifest('passwd: "mypassword123"');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_PASSWORD_ASSIGN')).toBeDefined();
    });

    it('should detect generic API token', () => {
      const manifest = makeManifest('api_key = "sk_prod_7hR9kLmN2pQ4xY6zB8vD0eF3gH5jK1"');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_GENERIC_TOKEN')).toBeDefined();
    });

    it('should detect generic access token', () => {
      const manifest = makeManifest('access_token: "ABCDEFghijklmnop1234567890abcdef"');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'SECRET_GENERIC_TOKEN')).toBeDefined();
    });

    it('should not flag clean content', () => {
      const manifest = makeManifest('# Hello\nA simple greeting tool.');
      const findings = analyzer.analyze(manifest);
      expect(findings).toHaveLength(0);
    });

    it('should set analyzer field correctly', () => {
      const manifest = makeManifest('AKIAIOSFODNN7EXAMPLE');
      const findings = analyzer.analyze(manifest);
      for (const finding of findings) {
        expect(finding.analyzer).toBe('secret-detection');
      }
    });
  });

  describe('high-entropy string detection', () => {
    it('should detect high-entropy quoted strings', () => {
      const manifest = makeManifest('token = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1v"');
      const findings = analyzer.analyze(manifest);
      const entropyFinding = findings.find(f => f.id === 'SECRET_HIGH_ENTROPY');
      expect(entropyFinding).toBeDefined();
      expect(entropyFinding!.severity).toBe(Severity.MEDIUM);
    });

    it('should not flag UUIDs as high-entropy', () => {
      const manifest = makeManifest('id = "550e8400-e29b-41d4-a716-446655440000"');
      const findings = analyzer.analyze(manifest);
      const entropyFinding = findings.find(f => f.id === 'SECRET_HIGH_ENTROPY');
      expect(entropyFinding).toBeUndefined();
    });

    it('should not flag URLs as high-entropy', () => {
      const manifest = makeManifest('url = "https://example.com/very/long/path/to/resource"');
      const findings = analyzer.analyze(manifest);
      const entropyFinding = findings.find(f => f.id === 'SECRET_HIGH_ENTROPY');
      expect(entropyFinding).toBeUndefined();
    });

    it('should not flag low-entropy repeated strings', () => {
      const manifest = makeManifest('val = "aaaaaaaaaaaaaaaaaaaaaaaaaa"');
      const findings = analyzer.analyze(manifest);
      const entropyFinding = findings.find(f => f.id === 'SECRET_HIGH_ENTROPY');
      expect(entropyFinding).toBeUndefined();
    });

    it('should include entropy value in description', () => {
      const manifest = makeManifest('secret = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1v"');
      const findings = analyzer.analyze(manifest);
      const entropyFinding = findings.find(f => f.id === 'SECRET_HIGH_ENTROPY');
      expect(entropyFinding).toBeDefined();
      expect(entropyFinding!.description).toContain('Shannon entropy');
      expect(entropyFinding!.description).toContain('bits/char');
    });
  });
});
