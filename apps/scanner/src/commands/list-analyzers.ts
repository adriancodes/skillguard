/**
 * `skillguard list-analyzers` command — show all available analyzers.
 */

import pc from 'picocolors';
import { getAllAnalyzers } from '../analyzers/index.js';

export function runListAnalyzers(format: 'terminal' | 'json' = 'terminal'): number {
  const analyzers = getAllAnalyzers();

  if (format === 'json') {
    const output = analyzers.map(a => ({
      id: a.id,
      name: a.name,
      description: a.description,
    }));
    console.log(JSON.stringify(output, null, 2));
    return 0;
  }

  console.log('');
  console.log(pc.bold(pc.cyan('Available Analyzers')));
  console.log(pc.dim('─'.repeat(60)));
  console.log('');

  for (const analyzer of analyzers) {
    console.log(`  ${pc.bold(analyzer.id.padEnd(28))} ${analyzer.name}`);
    console.log(`  ${' '.repeat(28)} ${pc.dim(analyzer.description)}`);
    console.log('');
  }

  console.log(pc.dim(`  Total: ${analyzers.length} analyzers`));
  console.log('');

  return 0;
}
