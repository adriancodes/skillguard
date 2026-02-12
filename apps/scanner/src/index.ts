/**
 * SkillGuard Scanner — Public API
 *
 * Exports the core scanning functions for use as a library.
 */

// Core types
export type {
  Finding,
  ScanResult,
  BatchScanResult,
  RiskScore,
  SkillManifest,
  SkillFile,
  ParsedFrontmatter,
  ParsedSkillMd,
  DetectionPattern,
  PatternMatch,
  ScanOptions,
  BatchOptions,
  Grade,
} from './types.js';

export { Severity, SEVERITY_ORDER, SEVERITY_WEIGHT } from './types.js';

// Scanner engine
export { scanSkill, scanBatch, inspectSkill } from './engine/scanner.js';

// File utilities
export { findSkillDirectories } from './engine/file-collector.js';

// Analyzers
export { BaseAnalyzer } from './analyzers/base.js';
export { getAllAnalyzers } from './analyzers/index.js';

// Scoring
export { calculateRiskScore } from './scoring/risk-scorer.js';

// Reporters
export { formatScanResult, formatBatchResult } from './reporters/terminal.js';
export { formatScanResultJson, formatBatchResultJson } from './reporters/json.js';
