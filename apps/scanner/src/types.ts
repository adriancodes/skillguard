/**
 * Core types for the SkillGuard scanner engine.
 *
 * These types define the data model shared across all analyzers, reporters,
 * and the scanner orchestrator.
 */

// ─── Severity ──────────────────────────────────────────

export enum Severity {
  CRITICAL = 'CRITICAL',
  HIGH = 'HIGH',
  MEDIUM = 'MEDIUM',
  LOW = 'LOW',
  INFO = 'INFO',
}

/** Numeric weight for scoring calculations */
export const SEVERITY_WEIGHT: Record<Severity, number> = {
  [Severity.CRITICAL]: 25,
  [Severity.HIGH]: 15,
  [Severity.MEDIUM]: 8,
  [Severity.LOW]: 3,
  [Severity.INFO]: 0,
};

/** Sort order (most severe first) */
export const SEVERITY_ORDER: Severity[] = [
  Severity.CRITICAL,
  Severity.HIGH,
  Severity.MEDIUM,
  Severity.LOW,
  Severity.INFO,
];

// ─── Findings ──────────────────────────────────────────

export interface Finding {
  /** Unique identifier for this finding type, e.g. "HTML_COMMENT_INJECTION" */
  id: string;
  /** Analyzer that produced this finding, e.g. "html-comment" */
  analyzer: string;
  /** Severity level */
  severity: Severity;
  /** Human-readable title */
  title: string;
  /** Detailed description of what was found */
  description: string;
  /** The actual suspicious content (truncated to 500 chars) */
  evidence: string;
  /** Relative file path within the skill directory */
  file: string;
  /** Line number where the finding was detected (1-based) */
  line?: number;
  /** Recommended action to take */
  recommendation: string;
}

// ─── Skill Manifest ────────────────────────────────────

export interface SkillFile {
  /** Relative path from skill root (e.g. "scripts/helper.py") */
  relativePath: string;
  /** Absolute path on filesystem */
  absolutePath: string;
  /** File contents (empty string for binary files) */
  content: string;
  /** Whether the file is binary (images, fonts, etc.) */
  binary: boolean;
  /** File size in bytes */
  size: number;
}

export interface ParsedFrontmatter {
  /** Raw YAML string between --- delimiters */
  raw: string;
  /** Parsed key-value pairs */
  data: Record<string, unknown>;
  /** Skill name from frontmatter */
  name?: string;
  /** Skill description from frontmatter */
  description?: string;
}

export interface ParsedSkillMd {
  /** Full raw file content */
  raw: string;
  /** Parsed frontmatter */
  frontmatter: ParsedFrontmatter;
  /** Markdown body (everything after frontmatter) */
  body: string;
  /** Dynamic context injections found: !`command` */
  dynamicInjections: Array<{ command: string; line: number }>;
  /** Argument placeholders found: $ARGUMENTS, $0, $1, etc. */
  argumentUsages: Array<{ placeholder: string; line: number; context: string }>;
}

export interface SkillManifest {
  /** Root directory path of the skill */
  path: string;
  /** Parsed SKILL.md */
  skillMd: ParsedSkillMd;
  /** All files in the skill directory, keyed by relative path */
  files: Map<string, SkillFile>;
  /** Whether this skill has scripts/ directory */
  hasScripts: boolean;
  /** Whether this skill has references/ directory */
  hasReferences: boolean;
  /** Whether this skill has assets/ directory */
  hasAssets: boolean;
  /** Warnings generated during file collection */
  warnings: string[];
}

// ─── Scan Results ──────────────────────────────────────

export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';

export interface RiskScore {
  /** Numeric score 0-100 (0=safe, 100=definitely malicious) */
  score: number;
  /** Letter grade */
  grade: Grade;
  /** Human-readable summary */
  summary: string;
  /** Whether combo multiplier was applied (multiple attack vectors) */
  comboDetected: boolean;
  /** Number of distinct analyzer categories with HIGH+ findings */
  distinctHighCategories: number;
}

export interface ScanResult {
  /** Skill metadata */
  skill: {
    name: string;
    path: string;
    description: string;
  };
  /** All findings from all analyzers */
  findings: Finding[];
  /** Aggregated risk score */
  riskScore: RiskScore;
  /** Warnings generated during file collection (e.g. symlink escapes, unreadable files) */
  warnings: string[];
  /** Time taken to scan in milliseconds */
  scanDuration: number;
  /** Scanner version */
  scannerVersion: string;
  /** Timestamp of scan */
  scannedAt: string;
}

/** Result for batch scanning multiple skills */
export interface BatchScanResult {
  results: ScanResult[];
  totalSkills: number;
  totalFindings: number;
  highestScore: number;
  scanDuration: number;
}

// ─── Detection Patterns ────────────────────────────────

export interface DetectionPattern {
  /** Unique ID for this pattern */
  id: string;
  /** Regex to match against content */
  pattern: RegExp;
  /** Severity if this pattern matches */
  severity: Severity;
  /** Title for the finding */
  title: string;
  /** Description template (can reference match groups) */
  description: string;
  /** Recommendation for the user */
  recommendation: string;
}

export interface PatternMatch {
  /** The pattern that matched */
  pattern: DetectionPattern;
  /** The matched text */
  match: string;
  /** Line number (1-based) */
  line: number;
  /** The full line of text where match was found */
  lineContent: string;
}

// ─── CLI Options ───────────────────────────────────────

export type OutputFormat = 'terminal' | 'json';
export type SortField = 'score' | 'name' | 'severity';

export interface ScanOptions {
  /** Path to scan */
  path: string;
  /** Output format */
  format: OutputFormat;
  /** Minimum severity to report */
  minSeverity: Severity;
  /** Fail (exit 1) if score exceeds this threshold */
  failOn?: number;
  /** Only run these analyzers (empty = all) */
  analyzers: string[];
  /** Skip these analyzers */
  excludeAnalyzers: string[];
  /** Upload results to registry */
  publish: boolean;
  /** Show all severity levels including INFO */
  verbose: boolean;
  /** Only output score and grade */
  quiet: boolean;
  /** Disable colored output */
  noColor: boolean;
}

export interface BatchOptions extends ScanOptions {
  /** Show only per-skill grades */
  summary: boolean;
  /** Sort field */
  sort: SortField;
}
