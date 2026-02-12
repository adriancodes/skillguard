import { describe, it, expect } from 'vitest';
import { calculateRiskScore } from '../../src/scoring/risk-scorer.js';
import { Severity } from '../../src/types.js';
import type { Finding } from '../../src/types.js';

function makeFinding(severity: Severity, analyzer: string): Finding {
  return {
    id: 'TEST',
    analyzer,
    severity,
    title: 'Test',
    description: 'Test',
    evidence: 'test',
    file: 'SKILL.md',
    recommendation: 'Test',
  };
}

describe('Risk scorer edge cases', () => {
  it('should handle empty findings array', () => {
    const result = calculateRiskScore([]);
    expect(result.score).toBe(0);
    expect(result.grade).toBe('A');
  });

  it('single CRITICAL should not get grade A', () => {
    const result = calculateRiskScore([makeFinding(Severity.CRITICAL, 'a1')]);
    expect(result.grade).not.toBe('A');
  });

  it('should cap at 100', () => {
    const many = Array.from({ length: 20 }, (_, i) => makeFinding(Severity.CRITICAL, `a-${i}`));
    const result = calculateRiskScore(many);
    expect(result.score).toBe(100);
  });

  it('should detect combo when 2+ analyzers have HIGH+ findings', () => {
    const result = calculateRiskScore([
      makeFinding(Severity.HIGH, 'analyzer-1'),
      makeFinding(Severity.HIGH, 'analyzer-2'),
    ]);
    expect(result.comboDetected).toBe(true);
  });

  it('should not detect combo for multiple findings from same analyzer', () => {
    const result = calculateRiskScore([
      makeFinding(Severity.HIGH, 'same'),
      makeFinding(Severity.HIGH, 'same'),
    ]);
    expect(result.comboDetected).toBe(false);
  });

  it('INFO findings should not affect score', () => {
    const result = calculateRiskScore([
      makeFinding(Severity.INFO, 'a1'),
      makeFinding(Severity.INFO, 'a2'),
      makeFinding(Severity.INFO, 'a3'),
    ]);
    expect(result.score).toBe(0);
    expect(result.grade).toBe('A');
  });

  it('should calculate combo multiplier correctly', () => {
    // 2 HIGH from different analyzers: base = 30, combo = 1.30, score = 39
    const result = calculateRiskScore([
      makeFinding(Severity.HIGH, 'a1'),
      makeFinding(Severity.HIGH, 'a2'),
    ]);
    expect(result.score).toBe(39); // 30 * 1.30 = 39
    expect(result.distinctHighCategories).toBe(2);
  });

  it('10 MEDIUM findings from different analyzers should score high', () => {
    const mediums = Array.from({ length: 10 }, (_, i) => makeFinding(Severity.MEDIUM, `a-${i}`));
    const result = calculateRiskScore(mediums);
    // base = 80, no combo (MEDIUM doesn't count), score = 80
    expect(result.score).toBe(80);
    expect(result.comboDetected).toBe(false);
  });

  it('should handle unknown severity gracefully', () => {
    const finding = makeFinding('UNKNOWN' as Severity, 'a1');
    expect(() => calculateRiskScore([finding])).not.toThrow();
  });
});
