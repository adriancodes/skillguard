/**
 * Core scanner orchestrator.
 *
 * Coordinates the full scan pipeline:
 * 1. Parse skill directory into a manifest
 * 2. Run all analyzers against the manifest
 * 3. Score the findings
 * 4. Return structured results
 */

import type { Finding, ScanResult, BatchScanResult, SkillManifest } from '../types.js';
import { Severity } from '../types.js';
import { buildManifest } from './skill-parser.js';
import { findSkillDirectories } from './file-collector.js';
import { BaseAnalyzer } from '../analyzers/base.js';
import { getAllAnalyzers } from '../analyzers/index.js';
import { calculateRiskScore } from '../scoring/risk-scorer.js';

const PACKAGE_VERSION = '1.0.0';

export interface ScannerOptions {
  /** Only run these analyzers (empty = all) */
  analyzers?: string[];
  /** Skip these analyzers */
  excludeAnalyzers?: string[];
}

/**
 * Scan a single skill directory or SKILL.md file.
 */
export function scanSkill(skillPath: string, options: ScannerOptions = {}): ScanResult {
  const startTime = performance.now();

  // 1. Build manifest
  const manifest = buildManifest(skillPath);

  // 2. Select analyzers
  const allAnalyzers = getAllAnalyzers();
  const analyzers = filterAnalyzers(allAnalyzers, options);

  // 3. Run all analyzers
  const findings: Finding[] = [];
  for (const analyzer of analyzers) {
    try {
      const analyzerFindings = analyzer.analyze(manifest);
      findings.push(...analyzerFindings);
    } catch (err) {
      // If an analyzer crashes, report it as a finding rather than failing the scan
      findings.push({
        id: 'ANALYZER_ERROR',
        analyzer: analyzer.id,
        severity: Severity.MEDIUM,
        title: `Analyzer '${analyzer.id}' failed during execution`,
        description: `Analyzer '${analyzer.name}' crashed: ${err instanceof Error ? err.message : String(err)}`,
        evidence: '',
        file: 'SKILL.md',
        recommendation: 'This may indicate incomplete scan coverage. Try updating SkillGuard or report this issue.',
      });
    }
  }

  // 4. Score
  const riskScore = calculateRiskScore(findings);

  const scanDuration = performance.now() - startTime;

  return {
    skill: {
      name: manifest.skillMd.frontmatter.name || extractSkillName(skillPath),
      path: skillPath,
      description: manifest.skillMd.frontmatter.description || '',
    },
    findings,
    riskScore,
    warnings: manifest.warnings,
    scanDuration,
    scannerVersion: PACKAGE_VERSION,
    scannedAt: new Date().toISOString(),
  };
}

/**
 * Scan all skills in a directory.
 */
export function scanBatch(parentDir: string, options: ScannerOptions = {}): BatchScanResult {
  const startTime = performance.now();

  const skillDirs = findSkillDirectories(parentDir);
  const results: ScanResult[] = [];

  for (const dir of skillDirs) {
    results.push(scanSkill(dir, options));
  }

  let totalFindings = 0;
  let highestScore = 0;
  for (const result of results) {
    totalFindings += result.findings.length;
    if (result.riskScore.score > highestScore) {
      highestScore = result.riskScore.score;
    }
  }

  return {
    results,
    totalSkills: results.length,
    totalFindings,
    highestScore,
    scanDuration: performance.now() - startTime,
  };
}

/**
 * Get information about a skill without running analyzers.
 */
export function inspectSkill(skillPath: string): SkillManifest {
  return buildManifest(skillPath);
}

/**
 * Filter analyzers based on include/exclude lists.
 */
function filterAnalyzers(analyzers: BaseAnalyzer[], options: ScannerOptions): BaseAnalyzer[] {
  let filtered = analyzers;

  if (options.analyzers && options.analyzers.length > 0) {
    const includeSet = new Set(options.analyzers.map(a => a.toLowerCase()));
    filtered = filtered.filter(a => includeSet.has(a.id.toLowerCase()));
  }

  if (options.excludeAnalyzers && options.excludeAnalyzers.length > 0) {
    const excludeSet = new Set(options.excludeAnalyzers.map(a => a.toLowerCase()));
    filtered = filtered.filter(a => !excludeSet.has(a.id.toLowerCase()));
  }

  return filtered;
}

/**
 * Extract a skill name from the directory path.
 */
function extractSkillName(skillPath: string): string {
  const parts = skillPath.replace(/\/$/, '').split('/');
  return parts[parts.length - 1] || 'unknown';
}
