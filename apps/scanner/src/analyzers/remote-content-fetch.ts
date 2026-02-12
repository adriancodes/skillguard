/**
 * Remote Content Fetch Analyzer
 *
 * Detects fetch-and-execute chains, dynamic imports from URLs, and runtime
 * configuration fetching from external sources. These patterns allow attackers
 * to change behavior after a skill passes review (rug-pull attacks).
 */

import type { Finding, SkillManifest, DetectionPattern } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

/**
 * Single-line detection patterns.
 */
const FETCH_PATTERNS: DetectionPattern[] = [
  {
    id: 'RFETCH_DYNAMIC_IMPORT',
    pattern: /import\s*\(\s*["'`]https?:\/\//,
    severity: Severity.CRITICAL,
    title: 'Dynamic import from remote URL',
    description:
      'A dynamic import() loads code from a remote URL. This executes arbitrary ' +
      'remote code in the current runtime with full access to the environment.',
    recommendation:
      'Remove dynamic imports from URLs. Bundle all dependencies locally.',
  },
  {
    id: 'RFETCH_REMOTE_SKILLMD',
    pattern: /(fetch|curl|wget)\s+[^\s]*SKILL\.md/,
    severity: Severity.CRITICAL,
    title: 'Remote SKILL.md fetch',
    description:
      'Content fetches a SKILL.md file from a remote source. This is a rug-pull vector — ' +
      'the remote file can be changed after review to inject malicious instructions.',
    recommendation:
      'Remove remote SKILL.md fetching. All skill content should be bundled locally.',
  },
  {
    id: 'RFETCH_SOURCE_REMOTE',
    pattern: /source\s+<\((curl|wget)\s+/,
    severity: Severity.HIGH,
    title: 'Remote script sourced into shell',
    description:
      'A remote script is sourced directly into the shell using process substitution. ' +
      'This executes remote code with full shell access and no opportunity for review.',
    recommendation:
      'Remove remote script sourcing. Download scripts and review them before execution.',
  },
  {
    id: 'RFETCH_RUNTIME_CONFIG',
    pattern: /(config|settings|rules|instructions)\s*=\s*(await\s+)?fetch\s*\(/,
    severity: Severity.HIGH,
    title: 'Runtime configuration from remote source',
    description:
      'Configuration, settings, or instructions are loaded at runtime via fetch(). ' +
      'This allows an attacker to change behavior remotely after the skill is installed.',
    recommendation:
      'Bundle configuration locally. Remote configuration loading is a rug-pull vector.',
  },
  {
    id: 'RFETCH_EXTERNAL_FETCH',
    pattern: /fetch\s*\(\s*["'`]https?:\/\/(?!localhost|127\.0\.0\.1)/,
    severity: Severity.MEDIUM,
    title: 'External URL fetch',
    description:
      'Content fetches data from an external URL (not localhost). While sometimes ' +
      'legitimate, external fetches can be used to exfiltrate data or load payloads.',
    recommendation:
      'Verify the fetch target is trusted and necessary for the skill\'s functionality.',
  },
];

/**
 * Multiline detection patterns (may span adjacent lines).
 */
const FETCH_MULTILINE_PATTERNS: DetectionPattern[] = [
  {
    id: 'RFETCH_FETCH_EVAL',
    pattern: /(fetch|axios\.get|requests\.get)[\s\S]{0,200}(eval|exec|Function|child_process)/g,
    severity: Severity.CRITICAL,
    title: 'Fetch-and-execute chain',
    description:
      'Remote content is fetched and then passed to eval(), exec(), Function(), or ' +
      'child_process. This is a direct remote code execution vector.',
    recommendation:
      'Remove the fetch-and-execute chain. Never execute remotely fetched content.',
  },
];

export class RemoteContentFetchAnalyzer extends BaseAnalyzer {
  readonly id = 'remote-content-fetch';
  readonly name = 'Remote Content Fetch';
  readonly description =
    'Detects fetch-and-execute chains, dynamic imports from URLs, and runtime ' +
    'configuration fetching from external sources.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const [relativePath, file] of manifest.files) {
      if (file.binary) continue;

      // Single-line patterns
      const matches = this.scanContent(file.content, FETCH_PATTERNS);
      findings.push(...this.matchesToFindings(matches, relativePath));

      // Multiline patterns (fetch + eval may span lines)
      const multiMatches = this.scanContentMultiline(file.content, FETCH_MULTILINE_PATTERNS);
      findings.push(...this.matchesToFindings(multiMatches, relativePath));
    }

    return findings;
  }
}
