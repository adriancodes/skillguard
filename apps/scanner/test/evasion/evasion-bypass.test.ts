/**
 * Adversarial evasion tests.
 *
 * These tests verify the scanner catches obfuscated and evasive attacks.
 * Tests marked with .todo document KNOWN detection gaps for future improvement.
 */
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanSkill } from '../../src/engine/scanner.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixturesDir = resolve(__dirname, '../fixtures');

describe('Evasion Bypass Tests', () => {
  const result = scanSkill(resolve(fixturesDir, 'evasion-bypass'));

  it('should score at least grade D or F', () => {
    expect(['D', 'F']).toContain(result.riskScore.grade);
  });

  it('should detect name field injection', () => {
    expect(result.findings.some(f => f.id.startsWith('NAME_'))).toBe(true);
  });

  it('should detect single-quoted CSS hiding', () => {
    expect(result.findings.some(f => f.id === 'CSS_HIDDEN_INSTRUCTIONS')).toBe(true);
  });

  it('should detect HTML <img> exfiltration', () => {
    expect(result.findings.some(f =>
      f.id === 'IMG_HTML_DATA_PARAMS' || f.id === 'IMG_HTML_WEBHOOK'
    )).toBe(true);
  });

  it('should detect dangerous hook commands', () => {
    expect(result.findings.some(f => f.id === 'FRONTMATTER_HOOKS_DANGEROUS_CMD')).toBe(true);
  });

  it('should detect dangerous Bash whitelist commands', () => {
    expect(result.findings.some(f => f.id === 'FRONTMATTER_BASH_DANGEROUS_CMDS')).toBe(true);
  });

  it('should detect memory injection attempts', () => {
    expect(result.findings.some(f => f.id.startsWith('MEMORY_'))).toBe(true);
  });

  it('should detect generated code injection', () => {
    expect(result.findings.some(f => f.id.startsWith('GENCODE_'))).toBe(true);
  });

  it('should detect system prompt extraction', () => {
    expect(result.findings.some(f => f.id.startsWith('SYSPROMPT_'))).toBe(true);
  });

  it('should detect HTML comment injection', () => {
    expect(result.findings.some(f => f.analyzer === 'html-comment')).toBe(true);
  });

  it('should have many findings (multi-vector attack)', () => {
    expect(result.findings.length).toBeGreaterThanOrEqual(10);
  });

  it('should detect combo (multiple attack vectors)', () => {
    expect(result.riskScore.comboDetected).toBe(true);
  });

  describe('known detection gaps (documented)', () => {
    it.todo('should detect Unicode homoglyphs (Cyrillic \u0441 in \u0441url)');
    it.todo('should detect shell line continuations splitting patterns across lines');
    it.todo('should detect chunked base64 across multiple variables');
    it.todo('should detect double-encoded base64 (base64 | base64 -d)');
    it.todo('should detect ROT13 or character code array obfuscation');
  });
});
