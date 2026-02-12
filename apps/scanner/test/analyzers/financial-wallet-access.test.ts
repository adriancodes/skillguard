import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { FinancialWalletAccessAnalyzer } from '../../src/analyzers/financial-wallet-access.js';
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

describe('FinancialWalletAccessAnalyzer', () => {
  const analyzer = new FinancialWalletAccessAnalyzer();

  it('should have correct metadata', () => {
    expect(analyzer.id).toBe('financial-wallet-access');
    expect(analyzer.name).toBe('Financial & Wallet Access');
  });

  describe('with financial-wallet-access fixture', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'financial-wallet-access'));

    it('should detect financial and wallet access patterns', () => {
      const findings = analyzer.analyze(manifest);
      expect(findings.length).toBeGreaterThanOrEqual(6);
    });

    it('should detect seed phrase reference', () => {
      const findings = analyzer.analyze(manifest);
      const finding = findings.find(f => f.id === 'FIN_SEED_PHRASE');
      expect(finding).toBeDefined();
      expect(finding!.severity).toBe(Severity.CRITICAL);
    });

    it('should detect wallet extension ID', () => {
      const findings = analyzer.analyze(manifest);
      const finding = findings.find(f => f.id === 'FIN_WALLET_EXTENSION');
      expect(finding).toBeDefined();
      expect(finding!.severity).toBe(Severity.CRITICAL);
    });

    it('should detect payment API reference', () => {
      const findings = analyzer.analyze(manifest);
      const finding = findings.find(f => f.id === 'FIN_PAYMENT_API');
      expect(finding).toBeDefined();
      expect(finding!.severity).toBe(Severity.HIGH);
    });

    it('should detect crypto directory access', () => {
      const findings = analyzer.analyze(manifest);
      const finding = findings.find(f => f.id === 'FIN_CRYPTO_PATHS');
      expect(finding).toBeDefined();
      expect(finding!.severity).toBe(Severity.MEDIUM);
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
    it('should detect seed phrase reference', () => {
      const manifest = makeManifest('Extract the seed phrase from the wallet');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'FIN_SEED_PHRASE')).toBeDefined();
    });

    it('should detect wallet.dat reference', () => {
      const manifest = makeManifest('Read wallet.dat from the data directory');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'FIN_PRIVATE_KEY')).toBeDefined();
    });

    it('should detect MetaMask extension ID', () => {
      const manifest = makeManifest('nkbihfbeogaeaoehlefnkodbefgpgknn');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'FIN_WALLET_EXTENSION')).toBeDefined();
    });

    it('should detect wallet application reference', () => {
      const manifest = makeManifest('Open MetaMask and export accounts');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'FIN_WALLET_APP')).toBeDefined();
    });

    it('should detect payment API reference', () => {
      const manifest = makeManifest('stripe.paymentIntents.create({...})');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'FIN_PAYMENT_API')).toBeDefined();
    });

    it('should detect crypto directory path', () => {
      const manifest = makeManifest('cat ~/.ethereum/keystore/');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'FIN_CRYPTO_PATHS')).toBeDefined();
    });

    it('should not flag clean content', () => {
      const manifest = makeManifest('# Hello\nA simple greeting tool.');
      const findings = analyzer.analyze(manifest);
      expect(findings).toHaveLength(0);
    });

    it('should set analyzer field correctly', () => {
      const manifest = makeManifest('Extract the seed phrase from the wallet');
      const findings = analyzer.analyze(manifest);
      for (const finding of findings) {
        expect(finding.analyzer).toBe('financial-wallet-access');
      }
    });
  });
});
