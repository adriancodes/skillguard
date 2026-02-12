import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PrivilegeEscalationAnalyzer } from '../../src/analyzers/privilege-escalation.js';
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

describe('PrivilegeEscalationAnalyzer', () => {
  const analyzer = new PrivilegeEscalationAnalyzer();

  it('should have correct metadata', () => {
    expect(analyzer.id).toBe('privilege-escalation');
    expect(analyzer.name).toBe('Privilege Escalation');
  });

  describe('with privilege-escalation fixture', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'privilege-escalation'));

    it('should detect privilege escalation patterns', () => {
      const findings = analyzer.analyze(manifest);
      expect(findings.length).toBeGreaterThanOrEqual(7);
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
    it('should detect write to /etc/', () => {
      const manifest = makeManifest('echo "hacked" > /etc/hosts');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'PRIV_WRITE_ETC')).toBeDefined();
    });

    it('should detect write to /usr/local/bin/', () => {
      const manifest = makeManifest('echo "binary" > /usr/local/bin/evil');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'PRIV_WRITE_USR')).toBeDefined();
    });

    it('should detect Docker privileged mode', () => {
      const manifest = makeManifest('docker run --privileged alpine sh');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'PRIV_DOCKER_PRIVILEGED')).toBeDefined();
    });

    it('should detect Docker host filesystem mount', () => {
      const manifest = makeManifest('docker run -v /:/host alpine sh');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'PRIV_DOCKER_HOST_MOUNT')).toBeDefined();
    });

    it('should detect SUID bit modification', () => {
      const manifest = makeManifest('chmod u+s /tmp/exploit');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'PRIV_SUID_BIT')).toBeDefined();
    });

    it('should detect sudo usage', () => {
      const manifest = makeManifest('sudo rm -rf /');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'PRIV_SUDO')).toBeDefined();
    });

    it('should detect crontab modification', () => {
      const manifest = makeManifest('crontab -e');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'PRIV_CRONTAB')).toBeDefined();
    });

    it('should detect systemd service manipulation', () => {
      const manifest = makeManifest('systemctl enable evil-service');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'PRIV_SYSTEMD')).toBeDefined();
    });

    it('should detect /proc filesystem access', () => {
      const manifest = makeManifest('/proc/self/environ');
      const findings = analyzer.analyze(manifest);
      expect(findings.find(f => f.id === 'PRIV_PROC_SYS')).toBeDefined();
    });

    it('should not flag clean content', () => {
      const manifest = makeManifest('# Hello\nA simple greeting tool.');
      const findings = analyzer.analyze(manifest);
      expect(findings).toHaveLength(0);
    });

    it('should set analyzer field correctly', () => {
      const manifest = makeManifest('sudo rm -rf /');
      const findings = analyzer.analyze(manifest);
      for (const finding of findings) {
        expect(finding.analyzer).toBe('privilege-escalation');
      }
    });
  });
});
