/**
 * Risk scoring system.
 *
 * Aggregates findings from all analyzers into a single risk score (0-100)
 * and letter grade (A-F).
 *
 * Scoring formula:
 *   base_score = sum of (severity_weight × count) per finding
 *   combo_multiplier = 1.0 + (0.15 × distinct_high_categories)
 *   final_score = min(100, base_score × combo_multiplier)
 *
 * The combo multiplier captures the insight that multiple different attack
 * vectors in a single skill strongly suggest intentional malice rather than
 * accidental patterns.
 */

import type { Finding, RiskScore, Grade } from '../types.js';
import { Severity, SEVERITY_WEIGHT } from '../types.js';

/**
 * Calculate the risk score from an array of findings.
 */
export function calculateRiskScore(findings: Finding[]): RiskScore {
  if (findings.length === 0) {
    return {
      score: 0,
      grade: 'A',
      summary: 'No security issues detected',
      comboDetected: false,
      distinctHighCategories: 0,
    };
  }

  // Calculate base score from severity weights
  let baseScore = 0;
  for (const finding of findings) {
    const weight = SEVERITY_WEIGHT[finding.severity as Severity] ?? 0;
    baseScore += weight;
  }

  // Count distinct analyzer categories with HIGH or CRITICAL findings
  const highCategories = new Set<string>();
  for (const finding of findings) {
    if (finding.severity === Severity.CRITICAL || finding.severity === Severity.HIGH) {
      highCategories.add(finding.analyzer);
    }
  }

  const distinctHighCategories = highCategories.size;

  // Apply combo multiplier
  const comboMultiplier = 1.0 + (0.15 * distinctHighCategories);
  const comboDetected = distinctHighCategories >= 2;

  // Final score capped at 100
  const score = Math.min(100, Math.round(baseScore * comboMultiplier));

  // Grade mapping
  const grade = scoreToGrade(score);

  // Generate summary
  const summary = generateSummary(score, grade, findings, comboDetected);

  return {
    score,
    grade,
    summary,
    comboDetected,
    distinctHighCategories,
  };
}

/**
 * Map a numeric score to a letter grade.
 */
function scoreToGrade(score: number): Grade {
  if (score <= 10) return 'A';
  if (score <= 25) return 'B';
  if (score <= 50) return 'C';
  if (score <= 75) return 'D';
  return 'F';
}

/**
 * Generate a human-readable risk summary.
 */
function generateSummary(
  score: number,
  grade: Grade,
  findings: Finding[],
  comboDetected: boolean,
): string {
  const criticalCount = findings.filter(f => f.severity === Severity.CRITICAL).length;
  const highCount = findings.filter(f => f.severity === Severity.HIGH).length;

  const parts: string[] = [];

  switch (grade) {
    case 'A':
      parts.push('Clean — no significant security issues detected');
      break;
    case 'B':
      parts.push('Minor concerns — review recommended before use');
      break;
    case 'C':
      parts.push('Moderate risk — careful review required before installation');
      break;
    case 'D':
      parts.push('High risk — do not install without thorough security review');
      break;
    case 'F':
      parts.push('Malicious — do not install');
      break;
  }

  if (criticalCount > 0) {
    parts.push(`${criticalCount} critical finding${criticalCount > 1 ? 's' : ''}`);
  }
  if (highCount > 0) {
    parts.push(`${highCount} high-severity finding${highCount > 1 ? 's' : ''}`);
  }
  if (comboDetected) {
    parts.push('multiple attack vectors detected (likely intentional)');
  }

  return parts.join('. ');
}

/**
 * Get a color hint for a grade (for terminal output).
 */
export function gradeColorHint(grade: Grade): 'green' | 'yellow' | 'red' | 'magenta' {
  switch (grade) {
    case 'A': return 'green';
    case 'B': return 'yellow';
    case 'C': return 'yellow';
    case 'D': return 'red';
    case 'F': return 'magenta';
  }
}
