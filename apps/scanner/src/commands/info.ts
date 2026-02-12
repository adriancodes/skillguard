/**
 * `skillguard info <path>` command — show parsed skill metadata.
 */

import { resolve } from 'node:path';
import { existsSync } from 'node:fs';
import pc from 'picocolors';
import { inspectSkill } from '../engine/scanner.js';

export function runInfo(path: string, format: 'terminal' | 'json' = 'terminal'): number {
  const skillPath = resolve(path);

  if (!existsSync(skillPath)) {
    console.error(`Error: Path not found: ${skillPath}`);
    return 1;
  }

  const manifest = inspectSkill(skillPath);

  if (format === 'json') {
    const output = {
      name: manifest.skillMd.frontmatter.name || 'unknown',
      description: manifest.skillMd.frontmatter.description || '',
      path: manifest.path,
      frontmatter: manifest.skillMd.frontmatter.data,
      files: [...manifest.files.keys()],
      hasScripts: manifest.hasScripts,
      hasReferences: manifest.hasReferences,
      hasAssets: manifest.hasAssets,
      dynamicInjections: manifest.skillMd.dynamicInjections,
      argumentUsages: manifest.skillMd.argumentUsages,
    };
    console.log(JSON.stringify(output, null, 2));
    return 0;
  }

  // Terminal output
  const lines: string[] = [];

  lines.push('');
  lines.push(pc.bold(pc.cyan('Skill Info')));
  lines.push(pc.dim('─'.repeat(50)));
  lines.push(`  Name:        ${manifest.skillMd.frontmatter.name || pc.dim('(not set)')}`);
  lines.push(`  Description: ${truncate(manifest.skillMd.frontmatter.description || '(not set)', 60)}`);
  lines.push(`  Path:        ${manifest.path}`);
  lines.push('');

  // Frontmatter fields
  lines.push(pc.bold('  Frontmatter:'));
  const fm = manifest.skillMd.frontmatter.data;
  for (const [key, value] of Object.entries(fm)) {
    const displayValue = typeof value === 'string'
      ? truncate(value, 60)
      : JSON.stringify(value);
    lines.push(`    ${key}: ${displayValue}`);
  }
  lines.push('');

  // Files
  lines.push(pc.bold('  Files:'));
  lines.push(`    Total: ${manifest.files.size}`);
  lines.push(`    Scripts:    ${manifest.hasScripts ? pc.yellow('yes') : pc.dim('no')}`);
  lines.push(`    References: ${manifest.hasReferences ? pc.yellow('yes') : pc.dim('no')}`);
  lines.push(`    Assets:     ${manifest.hasAssets ? pc.dim('yes') : pc.dim('no')}`);
  lines.push('');

  for (const [relPath, file] of manifest.files) {
    const sizeStr = file.size < 1024
      ? `${file.size}B`
      : `${(file.size / 1024).toFixed(1)}KB`;
    const marker = file.binary ? pc.dim('[binary]') : '';
    lines.push(`    ${relPath} ${pc.dim(sizeStr)} ${marker}`);
  }

  // Dynamic injections
  if (manifest.skillMd.dynamicInjections.length > 0) {
    lines.push('');
    lines.push(pc.bold(pc.yellow('  Dynamic Injections (!`command`):')));
    for (const inj of manifest.skillMd.dynamicInjections) {
      lines.push(`    Line ${inj.line}: ${pc.red(inj.command)}`);
    }
  }

  // Argument usages
  if (manifest.skillMd.argumentUsages.length > 0) {
    lines.push('');
    lines.push(pc.bold('  Argument Placeholders:'));
    for (const arg of manifest.skillMd.argumentUsages) {
      lines.push(`    Line ${arg.line}: ${arg.placeholder} in: ${pc.dim(truncate(arg.context, 60))}`);
    }
  }

  lines.push('');

  console.log(lines.join('\n'));
  return 0;
}

function truncate(str: string, max: number): string {
  if (str.length <= max) return str;
  return str.slice(0, max - 3) + '...';
}
