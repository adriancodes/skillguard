import { calculateRiskScore } from '../../src/scoring/risk-scorer.js';
import { Severity } from '../../src/types.js';
import type { Finding } from '../../src/types.js';

function makeFinding(opts: { severity: Severity; analyzer?: string }): Finding {
  return {
    id: 'TEST_FINDING',
    analyzer: opts.analyzer ?? 'test-analyzer',
    severity: opts.severity,
    title: 'Test finding',
    description: 'A test finding',
    evidence: 'test evidence',
    file: 'SKILL.md',
    recommendation: 'Fix it',
  };
}

describe('calculateRiskScore', () => {
  describe('empty findings', () => {
    it('should return score 0 and grade A', () => {
      const result = calculateRiskScore([]);
      expect(result.score).toBe(0);
      expect(result.grade).toBe('A');
      expect(result.comboDetected).toBe(false);
      expect(result.distinctHighCategories).toBe(0);
    });

    it('should have a clean summary', () => {
      const result = calculateRiskScore([]);
      expect(result.summary).toContain('No security issues');
    });
  });

  describe('single finding scoring', () => {
    it('should score CRITICAL at 25 base with 1 high category', () => {
      const findings = [makeFinding({ severity: Severity.CRITICAL })];
      const result = calculateRiskScore(findings);
      // base = 25, combo = 1.0 + 0.15*1 = 1.15, final = round(25*1.15) = 29
      expect(result.score).toBe(29);
      expect(result.grade).toBe('C');
    });

    it('should score HIGH at 15 base with 1 high category', () => {
      const findings = [makeFinding({ severity: Severity.HIGH })];
      const result = calculateRiskScore(findings);
      // base = 15, combo = 1.15, final = round(15*1.15) = 17
      expect(result.score).toBe(17);
      expect(result.grade).toBe('B');
    });

    it('should score MEDIUM at 8 base with no high category', () => {
      const findings = [makeFinding({ severity: Severity.MEDIUM })];
      const result = calculateRiskScore(findings);
      // base = 8, no HIGH+ findings so distinctHighCategories = 0
      // combo = 1.0 + 0.15*0 = 1.0, final = 8
      expect(result.score).toBe(8);
      expect(result.grade).toBe('A');
    });

    it('should score LOW at 3 base', () => {
      const findings = [makeFinding({ severity: Severity.LOW })];
      const result = calculateRiskScore(findings);
      // base = 3, no high categories, combo = 1.0, final = 3
      expect(result.score).toBe(3);
      expect(result.grade).toBe('A');
    });

    it('should score INFO at 0', () => {
      const findings = [makeFinding({ severity: Severity.INFO })];
      const result = calculateRiskScore(findings);
      expect(result.score).toBe(0);
      expect(result.grade).toBe('A');
    });
  });

  describe('combo multiplier', () => {
    it('should apply combo multiplier with 2+ distinct high categories', () => {
      const findings = [
        makeFinding({ severity: Severity.CRITICAL, analyzer: 'analyzer-a' }),
        makeFinding({ severity: Severity.HIGH, analyzer: 'analyzer-b' }),
      ];
      const result = calculateRiskScore(findings);
      // base = 25 + 15 = 40
      // distinct high categories = 2 (analyzer-a, analyzer-b)
      // combo = 1.0 + 0.15*2 = 1.3
      // final = round(40 * 1.3) = 52
      expect(result.score).toBe(52);
      expect(result.comboDetected).toBe(true);
      expect(result.distinctHighCategories).toBe(2);
    });

    it('should not flag combo with only 1 distinct high category', () => {
      const findings = [
        makeFinding({ severity: Severity.CRITICAL, analyzer: 'same-analyzer' }),
        makeFinding({ severity: Severity.CRITICAL, analyzer: 'same-analyzer' }),
      ];
      const result = calculateRiskScore(findings);
      // base = 50, distinct = 1, combo = 1.15
      // final = round(50 * 1.15) = 57 (JS floating point: 50*1.15=57.4999...)
      expect(result.score).toBe(57);
      expect(result.comboDetected).toBe(false);
      expect(result.distinctHighCategories).toBe(1);
    });

    it('should count MEDIUM/LOW/INFO as not contributing to high categories', () => {
      const findings = [
        makeFinding({ severity: Severity.MEDIUM, analyzer: 'analyzer-a' }),
        makeFinding({ severity: Severity.LOW, analyzer: 'analyzer-b' }),
        makeFinding({ severity: Severity.INFO, analyzer: 'analyzer-c' }),
      ];
      const result = calculateRiskScore(findings);
      expect(result.distinctHighCategories).toBe(0);
      expect(result.comboDetected).toBe(false);
    });
  });

  describe('score capping', () => {
    it('should cap score at 100', () => {
      // Create many CRITICAL findings to exceed 100
      const findings = Array.from({ length: 10 }, (_, i) =>
        makeFinding({ severity: Severity.CRITICAL, analyzer: `analyzer-${i}` })
      );
      const result = calculateRiskScore(findings);
      expect(result.score).toBe(100);
    });
  });

  describe('grade boundaries', () => {
    it('should assign grade A for score 0-10', () => {
      // Score 0
      expect(calculateRiskScore([]).grade).toBe('A');

      // Score ~8 (single MEDIUM)
      const medium = [makeFinding({ severity: Severity.MEDIUM })];
      expect(calculateRiskScore(medium).grade).toBe('A');

      // Score ~3 (single LOW)
      const low = [makeFinding({ severity: Severity.LOW })];
      expect(calculateRiskScore(low).grade).toBe('A');
    });

    it('should assign grade B for score 11-25', () => {
      // Single HIGH = 15 * 1.15 = 17
      const high = [makeFinding({ severity: Severity.HIGH })];
      const result = calculateRiskScore(high);
      expect(result.grade).toBe('B');
    });

    it('should assign grade C for score 26-50', () => {
      // Single CRITICAL = 25 * 1.15 = 29
      const critical = [makeFinding({ severity: Severity.CRITICAL })];
      const result = calculateRiskScore(critical);
      expect(result.grade).toBe('C');
    });

    it('should assign grade D for score 51-75', () => {
      // 2 CRITICALs from different analyzers = 50 * 1.3 = 65
      const findings = [
        makeFinding({ severity: Severity.CRITICAL, analyzer: 'a' }),
        makeFinding({ severity: Severity.CRITICAL, analyzer: 'b' }),
      ];
      const result = calculateRiskScore(findings);
      // base=50, distinctHigh=2, combo=1.3, score=65
      expect(result.grade).toBe('D');
    });

    it('should assign grade F for score 76+', () => {
      // Many CRITICAL findings from different analyzers
      const findings = [
        makeFinding({ severity: Severity.CRITICAL, analyzer: 'a' }),
        makeFinding({ severity: Severity.CRITICAL, analyzer: 'b' }),
        makeFinding({ severity: Severity.CRITICAL, analyzer: 'c' }),
        makeFinding({ severity: Severity.CRITICAL, analyzer: 'd' }),
      ];
      const result = calculateRiskScore(findings);
      // base=100, distinctHigh=4, combo=1.6, score=min(100, 160)=100
      expect(result.score).toBe(100);
      expect(result.grade).toBe('F');
    });
  });

  describe('grade boundary edge cases', () => {
    // Grade mapping:
    //   0-10   = A
    //   11-25  = B
    //   26-50  = C
    //   51-75  = D
    //   76-100 = F
    //
    // To hit exact boundary scores we use only MEDIUM(8) and LOW(3) findings
    // (all from the same analyzer) so distinctHighCategories = 0 and combo = 1.0,
    // meaning final score = base score exactly.

    it('should return grade A for score 0', () => {
      const result = calculateRiskScore([]);
      expect(result.score).toBe(0);
      expect(result.grade).toBe('A');
    });

    it('should return grade A for score 9 (closest achievable to boundary 10)', () => {
      // 3 LOW = base 9, combo 1.0 => score 9
      const findings = Array.from({ length: 3 }, () =>
        makeFinding({ severity: Severity.LOW })
      );
      const result = calculateRiskScore(findings);
      expect(result.score).toBe(9);
      expect(result.grade).toBe('A');
    });

    it('should return grade B for score 11', () => {
      // 1 MEDIUM + 1 LOW = base 11, combo 1.0 => score 11
      const findings = [
        makeFinding({ severity: Severity.MEDIUM }),
        makeFinding({ severity: Severity.LOW }),
      ];
      const result = calculateRiskScore(findings);
      expect(result.score).toBe(11);
      expect(result.grade).toBe('B');
    });

    it('should return grade B for score 25', () => {
      // 2 MEDIUM + 3 LOW = base 16+9=25, combo 1.0 => score 25
      const findings = [
        makeFinding({ severity: Severity.MEDIUM }),
        makeFinding({ severity: Severity.MEDIUM }),
        makeFinding({ severity: Severity.LOW }),
        makeFinding({ severity: Severity.LOW }),
        makeFinding({ severity: Severity.LOW }),
      ];
      const result = calculateRiskScore(findings);
      expect(result.score).toBe(25);
      expect(result.grade).toBe('B');
    });

    it('should return grade C for score 26', () => {
      // 1 MEDIUM + 6 LOW = base 8+18=26, combo 1.0 => score 26
      const findings = [
        makeFinding({ severity: Severity.MEDIUM }),
        ...Array.from({ length: 6 }, () => makeFinding({ severity: Severity.LOW })),
      ];
      const result = calculateRiskScore(findings);
      expect(result.score).toBe(26);
      expect(result.grade).toBe('C');
    });

    it('should return grade C for score 50', () => {
      // 4 MEDIUM + 6 LOW = base 32+18=50, combo 1.0 => score 50
      const findings = [
        ...Array.from({ length: 4 }, () => makeFinding({ severity: Severity.MEDIUM })),
        ...Array.from({ length: 6 }, () => makeFinding({ severity: Severity.LOW })),
      ];
      const result = calculateRiskScore(findings);
      expect(result.score).toBe(50);
      expect(result.grade).toBe('C');
    });

    it('should return grade D for score 51', () => {
      // 6 MEDIUM + 1 LOW = base 48+3=51, combo 1.0 => score 51
      const findings = [
        ...Array.from({ length: 6 }, () => makeFinding({ severity: Severity.MEDIUM })),
        makeFinding({ severity: Severity.LOW }),
      ];
      const result = calculateRiskScore(findings);
      expect(result.score).toBe(51);
      expect(result.grade).toBe('D');
    });

    it('should return grade D for score 75', () => {
      // 9 MEDIUM + 1 LOW = base 72+3=75, combo 1.0 => score 75
      const findings = [
        ...Array.from({ length: 9 }, () => makeFinding({ severity: Severity.MEDIUM })),
        makeFinding({ severity: Severity.LOW }),
      ];
      const result = calculateRiskScore(findings);
      expect(result.score).toBe(75);
      expect(result.grade).toBe('D');
    });

    it('should return grade F for score 76', () => {
      // 8 MEDIUM + 4 LOW = base 64+12=76, combo 1.0 => score 76
      const findings = [
        ...Array.from({ length: 8 }, () => makeFinding({ severity: Severity.MEDIUM })),
        ...Array.from({ length: 4 }, () => makeFinding({ severity: Severity.LOW })),
      ];
      const result = calculateRiskScore(findings);
      expect(result.score).toBe(76);
      expect(result.grade).toBe('F');
    });

    it('should return grade F for score 100', () => {
      // Many CRITICAL findings from different analyzers to exceed cap
      const findings = Array.from({ length: 10 }, (_, i) =>
        makeFinding({ severity: Severity.CRITICAL, analyzer: `analyzer-${i}` })
      );
      const result = calculateRiskScore(findings);
      expect(result.score).toBe(100);
      expect(result.grade).toBe('F');
    });
  });

  describe('summary generation', () => {
    it('should mention critical findings count', () => {
      const findings = [
        makeFinding({ severity: Severity.CRITICAL }),
        makeFinding({ severity: Severity.CRITICAL }),
      ];
      const result = calculateRiskScore(findings);
      expect(result.summary).toContain('2 critical finding');
    });

    it('should mention high findings count', () => {
      const findings = [
        makeFinding({ severity: Severity.HIGH }),
      ];
      const result = calculateRiskScore(findings);
      expect(result.summary).toContain('1 high-severity finding');
    });

    it('should mention combo detection', () => {
      const findings = [
        makeFinding({ severity: Severity.CRITICAL, analyzer: 'a' }),
        makeFinding({ severity: Severity.HIGH, analyzer: 'b' }),
      ];
      const result = calculateRiskScore(findings);
      expect(result.summary).toContain('multiple attack vectors');
    });
  });
});
