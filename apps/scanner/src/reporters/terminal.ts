/**
 * Terminal reporter — rich, color-coded output for the CLI.
 */

import pc from 'picocolors';
import type { ScanResult, BatchScanResult, Finding, Grade } from '../types.js';
import { Severity, SEVERITY_ORDER } from '../types.js';

/**
 * Format a single scan result for terminal output.
 */
export function formatScanResult(result: ScanResult, options: { quiet?: boolean; minSeverity?: Severity; noColor?: boolean } = {}): string {
  if (options.noColor) {
    // picocolors respects NO_COLOR env var, but we also support --no-color flag
    process.env.NO_COLOR = '1';
  }

  if (options.quiet) {
    return formatQuiet(result);
  }

  const lines: string[] = [];

  // Header box
  lines.push('');
  lines.push(pc.bold('╔══════════════════════════════════════════════════════╗'));
  lines.push(pc.bold(`║  ${pc.cyan('SkillGuard')} Scan Report${' '.repeat(31)}║`));
  lines.push(pc.bold('╠══════════════════════════════════════════════════════╣'));
  lines.push(pc.bold(`║  Skill: ${padRight(result.skill.name, 43)}║`));
  lines.push(pc.bold(`║  Path:  ${padRight(truncatePath(result.skill.path, 43), 43)}║`));
  lines.push(pc.bold(`║  Score: ${padRight(formatScore(result), 43)}║`));
  lines.push(pc.bold('╚══════════════════════════════════════════════════════╝'));
  lines.push('');

  // Severity summary
  const counts = countBySeverity(result.findings);
  for (const sev of SEVERITY_ORDER) {
    const count = counts[sev] || 0;
    const label = padRight(`${sev}`, 10);
    const countStr = `${count} finding${count !== 1 ? 's' : ''}`;
    if (count > 0) {
      lines.push(`  ${colorSeverity(sev, label)} ${countStr}`);
    } else {
      lines.push(`  ${pc.dim(label)} ${pc.dim(countStr)}`);
    }
  }

  lines.push('');

  // Warnings from file collection
  if (result.warnings && result.warnings.length > 0) {
    lines.push(pc.yellow('  \u26A0 Warnings:'));
    for (const warning of result.warnings) {
      lines.push(pc.yellow(`    \u2022 ${warning}`));
    }
    lines.push('');
  }

  // Findings grouped by severity
  const minSevIndex = options.minSeverity
    ? SEVERITY_ORDER.indexOf(options.minSeverity)
    : SEVERITY_ORDER.length - 1;

  const filteredFindings = result.findings.filter(f => {
    const idx = SEVERITY_ORDER.indexOf(f.severity as Severity);
    return idx <= minSevIndex;
  });

  if (filteredFindings.length === 0 && result.findings.length > 0) {
    lines.push(pc.dim(`  (${result.findings.length} findings hidden by severity filter)`));
  }

  // Group by severity
  for (const sev of SEVERITY_ORDER) {
    const sevFindings = filteredFindings.filter(f => f.severity === sev);
    if (sevFindings.length === 0) continue;

    lines.push(colorSeverity(sev, `─── ${sev} ${'─'.repeat(48 - sev.length)}`));
    lines.push('');

    for (const finding of sevFindings) {
      lines.push(formatFinding(finding, sev as Severity));
      lines.push('');
    }
  }

  // Footer
  if (result.riskScore.comboDetected) {
    lines.push(pc.yellow(`  ⚡ Multiple attack vectors detected — ${result.riskScore.distinctHighCategories} distinct categories with HIGH+ findings`));
    lines.push('');
  }

  lines.push(pc.dim(`  Scanned in ${result.scanDuration.toFixed(0)}ms | skillguard v${result.scannerVersion}`));
  lines.push('');

  return lines.join('\n');
}

/**
 * Format batch results for terminal output.
 */
export function formatBatchResult(batch: BatchScanResult, options: { summary?: boolean; noColor?: boolean } = {}): string {
  if (options.noColor) {
    process.env.NO_COLOR = '1';
  }

  const lines: string[] = [];

  lines.push('');
  lines.push(pc.bold(pc.cyan('SkillGuard Batch Scan')));
  lines.push(pc.dim(`─────────────────────────────────────────────────────`));
  lines.push(`  Skills scanned: ${batch.totalSkills}`);
  lines.push(`  Total findings: ${batch.totalFindings}`);
  lines.push(`  Highest score:  ${batch.highestScore}/100`);
  lines.push(`  Scan time:      ${batch.scanDuration.toFixed(0)}ms`);
  lines.push('');

  // Sort by score descending
  const sorted = [...batch.results].sort((a, b) => b.riskScore.score - a.riskScore.score);

  // Summary table
  lines.push(pc.bold(`  ${'Skill'.padEnd(30)} ${'Grade'.padEnd(7)} ${'Score'.padEnd(8)} Findings`));
  lines.push(pc.dim(`  ${'─'.repeat(30)} ${'─'.repeat(5)} ${'─'.repeat(5)} ${'─'.repeat(8)}`));

  for (const result of sorted) {
    const name = padRight(result.skill.name, 30);
    const grade = colorGrade(result.riskScore.grade, result.riskScore.grade.padEnd(7));
    const score = `${result.riskScore.score}`.padEnd(8);
    const findingCount = `${result.findings.length}`;
    lines.push(`  ${name} ${grade} ${score} ${findingCount}`);
  }

  lines.push('');

  // Full results if not summary mode
  if (!options.summary) {
    for (const result of sorted) {
      if (result.findings.length > 0) {
        lines.push(formatScanResult(result, { minSeverity: Severity.LOW }));
      }
    }
  }

  return lines.join('\n');
}

// ─── Helpers ───────────────────────────────────────────

function formatQuiet(result: ScanResult): string {
  const grade = result.riskScore.grade;
  const score = result.riskScore.score;
  return `${result.skill.name}: Grade ${grade} (${score}/100)`;
}

function formatScore(result: ScanResult): string {
  const { score, grade } = result.riskScore;
  const gradeLabel = gradeDescription(grade);
  return `${score}/100 (Grade ${grade} — ${gradeLabel})`;
}

function gradeDescription(grade: Grade): string {
  switch (grade) {
    case 'A': return 'Clean';
    case 'B': return 'Minor concerns';
    case 'C': return 'Moderate risk';
    case 'D': return 'High risk';
    case 'F': return 'Malicious';
  }
}

function formatFinding(finding: Finding, severity: Severity): string {
  const icon = severity === Severity.CRITICAL || severity === Severity.HIGH ? '⚠' : '●';
  const lines: string[] = [];
  lines.push(`  ${colorSeverity(severity, icon)} ${pc.bold(finding.id)} ${pc.dim(`(${finding.analyzer})`)}`);
  lines.push(`    ${finding.title}`);
  if (finding.file) {
    const loc = finding.line ? `${finding.file}:${finding.line}` : finding.file;
    lines.push(`    File: ${pc.underline(loc)}`);
  }
  if (finding.evidence) {
    const evidence = finding.evidence.length > 120
      ? finding.evidence.slice(0, 117) + '...'
      : finding.evidence;
    lines.push(`    Evidence: ${pc.dim(evidence)}`);
  }
  lines.push(`    ${pc.yellow('→')} ${finding.recommendation}`);
  return lines.join('\n');
}

function countBySeverity(findings: Finding[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }
  return counts;
}

function colorSeverity(severity: Severity | string, text: string): string {
  switch (severity) {
    case Severity.CRITICAL: return pc.magenta(text);
    case Severity.HIGH: return pc.red(text);
    case Severity.MEDIUM: return pc.yellow(text);
    case Severity.LOW: return pc.blue(text);
    case Severity.INFO: return pc.dim(text);
    default: return text;
  }
}

function colorGrade(grade: Grade, text: string): string {
  switch (grade) {
    case 'A': return pc.green(text);
    case 'B': return pc.green(text);
    case 'C': return pc.yellow(text);
    case 'D': return pc.red(text);
    case 'F': return pc.magenta(text);
  }
}

function padRight(str: string, len: number): string {
  if (str.length >= len) return str.slice(0, len);
  return str + ' '.repeat(len - str.length);
}

function truncatePath(path: string, maxLen: number): string {
  if (path.length <= maxLen) return path;
  return '...' + path.slice(path.length - maxLen + 3);
}
