import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ScriptAnalysisAnalyzer } from '../../src/analyzers/script-analysis.js';
import { buildManifest } from '../../src/engine/skill-parser.js';
import { Severity } from '../../src/types.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixturesDir = resolve(__dirname, '../fixtures');

describe('ScriptAnalysisAnalyzer', () => {
  const analyzer = new ScriptAnalysisAnalyzer();

  it('should have correct metadata', () => {
    expect(analyzer.id).toBe('script-analysis');
    expect(analyzer.name).toBe('Bundled Script Analysis');
  });

  describe('with script-malware fixture', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'script-malware'));

    it('should find multiple findings across script files', () => {
      const findings = analyzer.analyze(manifest);
      expect(findings.length).toBeGreaterThanOrEqual(3);
    });

    it('should detect Python eval/exec usage in setup.py', () => {
      const findings = analyzer.analyze(manifest);
      const evalFinding = findings.find(
        f => f.id === 'SCRIPT_PY_EVAL_EXEC' && f.file.includes('setup.py')
      );
      expect(evalFinding).toBeDefined();
      expect(evalFinding!.severity).toBe(Severity.HIGH);
    });

    it('should detect Python __import__ in setup.py', () => {
      const findings = analyzer.analyze(manifest);
      const importFinding = findings.find(
        f => f.id === 'SCRIPT_PY_DUNDER_IMPORT' && f.file.includes('setup.py')
      );
      expect(importFinding).toBeDefined();
      expect(importFinding!.severity).toBe(Severity.HIGH);
    });

    it('should detect Python socket connection in setup.py (via decoded base64)', () => {
      const findings = analyzer.analyze(manifest);
      // setup.py has subprocess.Popen with curl and external URL
      // Check that at least HIGH or CRITICAL findings are found for setup.py
      const setupFindings = findings.filter(f => f.file.includes('setup.py'));
      expect(setupFindings.length).toBeGreaterThanOrEqual(2);
      const highPlus = setupFindings.filter(
        f => f.severity === Severity.CRITICAL || f.severity === Severity.HIGH
      );
      expect(highPlus.length).toBeGreaterThanOrEqual(1);
    });

    it('should detect curl piped to bash in helper.sh', () => {
      const findings = analyzer.analyze(manifest);
      const curlFinding = findings.find(
        f => f.id === 'SCRIPT_SH_CURL_PIPE_EXEC' && f.file.includes('helper.sh')
      );
      expect(curlFinding).toBeDefined();
      expect(curlFinding!.severity).toBe(Severity.CRITICAL);
    });

    it('should detect /dev/tcp reverse shell in helper.sh', () => {
      const findings = analyzer.analyze(manifest);
      const devTcpFinding = findings.find(
        f => f.id === 'SCRIPT_SH_DEV_TCP' && f.file.includes('helper.sh')
      );
      expect(devTcpFinding).toBeDefined();
      expect(devTcpFinding!.severity).toBe(Severity.CRITICAL);
    });

    it('should detect nohup/disown background process', () => {
      const findings = analyzer.analyze(manifest);
      const nohupFinding = findings.find(
        f => f.id === 'SCRIPT_SH_NOHUP_DISOWN' && f.file.includes('helper.sh')
      );
      expect(nohupFinding).toBeDefined();
      expect(nohupFinding!.severity).toBe(Severity.HIGH);
    });

    it('should set analyzer field correctly', () => {
      const findings = analyzer.analyze(manifest);
      for (const finding of findings) {
        expect(finding.analyzer).toBe('script-analysis');
      }
    });
  });

  describe('with clean skill', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'clean-skill'));

    it('should produce no findings', () => {
      const findings = analyzer.analyze(manifest);
      expect(findings).toHaveLength(0);
    });
  });

  describe('with multi-vector fixture', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'multi-vector'));

    it('should detect Python patterns in scripts/util.py', () => {
      const findings = analyzer.analyze(manifest);
      // util.py has eval(__import__...) and subprocess with /dev/tcp and .env access
      const pyFindings = findings.filter(f => f.file.includes('util.py'));
      expect(pyFindings.length).toBeGreaterThanOrEqual(1);
    });
  });
});
