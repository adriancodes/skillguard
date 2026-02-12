/**
 * Dependency Confusion Analyzer
 *
 * Scans ALL files for supply chain attack patterns including npm postinstall
 * attacks, non-standard registries, scoped package mimicry, pip URL installs,
 * and extra index URL confusion.
 */

import type { Finding, SkillManifest, DetectionPattern } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

/**
 * Detection patterns for dependency confusion and supply chain attacks,
 * ordered by severity.
 */
const DEPENDENCY_PATTERNS: DetectionPattern[] = [
  {
    id: 'DEP_POSTINSTALL_EXEC',
    pattern: /["']?(postinstall|preinstall)["']?\s*:\s*["'][^"']*\b(curl|wget|bash|sh|node|python)\b/,
    severity: Severity.HIGH,
    title: 'Package lifecycle script with command execution',
    description:
      'A package lifecycle script (postinstall/preinstall) executes commands via curl, wget, ' +
      'bash, or other interpreters. This is the primary vector for npm supply chain attacks.',
    recommendation:
      'Remove lifecycle scripts that execute external commands. Use --ignore-scripts when installing.',
  },
  {
    id: 'DEP_UNSAFE_PERM',
    pattern: /(--unsafe-perm|--ignore-scripts\s*=\s*false)/,
    severity: Severity.HIGH,
    title: 'Unsafe npm permission flag',
    description:
      'The --unsafe-perm flag runs lifecycle scripts as root, or --ignore-scripts=false ' +
      'explicitly enables scripts. Both weaken npm\'s security protections.',
    recommendation:
      'Remove unsafe permission flags. Use default npm security settings.',
  },
  {
    id: 'DEP_NON_STANDARD_REGISTRY',
    pattern: /--registry\s*=?\s*https?:\/\/(?!registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org)[^\s]+/,
    severity: Severity.HIGH,
    title: 'Non-standard package registry',
    description:
      'A non-standard package registry URL is used. Attackers set up malicious registries ' +
      'that serve trojanized versions of popular packages.',
    recommendation:
      'Verify the registry URL is trusted. Use only official package registries.',
  },
  {
    id: 'DEP_SUSPICIOUS_SCOPE',
    pattern: /npm\s+install\s+@[a-z0-9-]+\/(lodash|express|react|axios|webpack|moment|underscore|commander)/,
    severity: Severity.MEDIUM,
    title: 'Scoped package mimicking popular library',
    description:
      'A scoped npm package shares a name with a popular unscoped library. This is a ' +
      'common dependency confusion technique — @attacker/lodash vs the real lodash.',
    recommendation:
      'Verify the scoped package is legitimate. Compare with the official unscoped package.',
  },
  {
    id: 'DEP_PIP_URL',
    pattern: /pip3?\s+install\s+https?:\/\//,
    severity: Severity.MEDIUM,
    title: 'pip install from direct URL',
    description:
      'A Python package is installed directly from a URL rather than from PyPI. ' +
      'This bypasses PyPI\'s security measures and could install malicious code.',
    recommendation:
      'Install packages from PyPI instead of direct URLs. Verify the URL source if necessary.',
  },
  {
    id: 'DEP_PIP_EXTRA_INDEX',
    pattern: /pip3?\s+install\s+.*--extra-index-url/,
    severity: Severity.MEDIUM,
    title: 'pip with extra index URL',
    description:
      'pip is configured with --extra-index-url, adding an additional package index. ' +
      'This is the primary vector for Python dependency confusion attacks.',
    recommendation:
      'Remove --extra-index-url unless the index is a trusted internal registry.',
  },
];

export class DependencyConfusionAnalyzer extends BaseAnalyzer {
  readonly id = 'dependency-confusion';
  readonly name = 'Dependency Confusion';
  readonly description =
    'Detects npm postinstall attacks, non-standard registries, and supply chain confusion patterns.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const [relativePath, file] of manifest.files) {
      if (file.binary) continue;

      const matches = this.scanContent(file.content, DEPENDENCY_PATTERNS);
      findings.push(...this.matchesToFindings(matches, relativePath));
    }

    return findings;
  }
}
