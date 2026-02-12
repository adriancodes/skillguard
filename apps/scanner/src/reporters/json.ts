/**
 * JSON reporter — structured output for CI pipelines and the web dashboard API.
 */

import type { ScanResult, BatchScanResult } from '../types.js';

/**
 * Format a single scan result as JSON.
 */
export function formatScanResultJson(result: ScanResult): string {
  return JSON.stringify(result, null, 2);
}

/**
 * Format batch results as JSON.
 */
export function formatBatchResultJson(batch: BatchScanResult): string {
  return JSON.stringify(batch, null, 2);
}

/**
 * Format a scan result as a minimal JSON object (for --quiet mode).
 */
export function formatScanResultJsonQuiet(result: ScanResult): string {
  return JSON.stringify({
    skill: result.skill.name,
    score: result.riskScore.score,
    grade: result.riskScore.grade,
    findings: result.findings.length,
    critical: result.findings.filter(f => f.severity === 'CRITICAL').length,
    high: result.findings.filter(f => f.severity === 'HIGH').length,
  });
}
