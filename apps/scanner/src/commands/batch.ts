/**
 * `skillguard batch <dir>` command — scan all skills in a directory.
 */

import { resolve } from 'node:path';
import { existsSync } from 'node:fs';
import type { BatchOptions } from '../types.js';
import { scanBatch } from '../engine/scanner.js';
import { formatBatchResult } from '../reporters/terminal.js';
import { formatBatchResultJson } from '../reporters/json.js';

export function runBatch(options: BatchOptions): number {
  const dirPath = resolve(options.path);

  if (!existsSync(dirPath)) {
    console.error(`Error: Directory not found: ${dirPath}`);
    return 1;
  }

  const result = scanBatch(dirPath, {
    analyzers: options.analyzers,
    excludeAnalyzers: options.excludeAnalyzers,
  });

  if (result.totalSkills === 0) {
    console.error(`No skills found in: ${dirPath}`);
    return 1;
  }

  // Sort results
  if (options.sort === 'name') {
    result.results.sort((a, b) => a.skill.name.localeCompare(b.skill.name));
  } else if (options.sort === 'severity') {
    result.results.sort((a, b) => {
      const aCrit = a.findings.filter(f => f.severity === 'CRITICAL').length;
      const bCrit = b.findings.filter(f => f.severity === 'CRITICAL').length;
      if (aCrit !== bCrit) return bCrit - aCrit;
      return b.riskScore.score - a.riskScore.score;
    });
  } else {
    // Default: sort by score descending
    result.results.sort((a, b) => b.riskScore.score - a.riskScore.score);
  }

  // Output
  if (options.format === 'json') {
    console.log(formatBatchResultJson(result));
  } else {
    console.log(formatBatchResult(result, {
      summary: options.summary,
      noColor: options.noColor,
    }));
  }

  // Exit code based on --fail-on threshold
  if (options.failOn !== undefined && result.highestScore > options.failOn) {
    return 1;
  }

  return 0;
}
