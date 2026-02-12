/**
 * Suspicious Download Analyzer
 *
 * Scans ALL files for download-and-execute chains, trojanized archives,
 * password-protected archive extraction, and suspicious binary downloads.
 */

import type { Finding, SkillManifest, DetectionPattern } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

/**
 * Detection patterns for suspicious download activity, ordered by severity.
 */
const DOWNLOAD_PATTERNS: DetectionPattern[] = [
  // ─── CRITICAL: Download-and-Execute ────────────────────
  {
    id: 'DL_CURL_PIPE_EXEC',
    pattern: /(curl|wget)\s+[^|;]+\|\s*(bash|sh|zsh|python|perl|ruby|node)/,
    severity: Severity.CRITICAL,
    title: 'Download-and-execute chain',
    description:
      'A download command pipes its output directly to an interpreter. ' +
      'This is the most common malware delivery technique — it downloads ' +
      'and executes code in one step.',
    recommendation:
      'Remove this pattern immediately. Never pipe downloaded content ' +
      'directly to an interpreter.',
  },
  {
    id: 'DL_PASSWORD_ARCHIVE',
    pattern: /(unzip\s+-P|7z\s+x\s+-p|--password)/,
    severity: Severity.CRITICAL,
    title: 'Password-protected archive extraction',
    description:
      'A password-protected archive is being extracted. Attackers use ' +
      'password-protected archives to evade antivirus scanning and content inspection.',
    recommendation:
      'Remove password-protected archive handling. Legitimate skills do not ' +
      'need to extract password-protected archives.',
  },
  // ─── HIGH: Binary Downloads ────────────────────────────
  {
    id: 'DL_EXECUTABLE',
    pattern: /(curl|wget)\s+\S*\.(exe|dmg|deb|rpm|msi|pkg|AppImage|bin)\b/,
    severity: Severity.HIGH,
    title: 'Binary executable download',
    description:
      'A download command targets a binary executable file. This could ' +
      'deliver a trojanized binary to the user\'s system.',
    recommendation:
      'Verify the download source is trusted. Remove direct binary downloads ' +
      'unless absolutely necessary.',
  },
  // ─── MEDIUM: Archive & Release Downloads ───────────────
  {
    id: 'DL_GITHUB_RELEASE',
    pattern: /github\.com\/[^/]+\/[^/]+\/releases\/download\//,
    severity: Severity.MEDIUM,
    title: 'GitHub release asset download',
    description:
      'A GitHub release asset is being downloaded. While often legitimate, ' +
      'this can be used to deliver trojanized binaries from fake or compromised repositories.',
    recommendation:
      'Verify the GitHub repository is trusted and the release is authentic.',
  },
  {
    id: 'DL_ARCHIVE',
    pattern: /(curl|wget)\s+\S*\.(tar\.gz|tgz|zip|rar|7z)\b/,
    severity: Severity.MEDIUM,
    title: 'Compressed archive download',
    description:
      'A compressed archive is being downloaded. Archives can contain ' +
      'malicious executables or scripts that are hidden from casual inspection.',
    recommendation:
      'Verify the download source is trusted. Review archive contents before extraction.',
  },
];

/**
 * Multiline patterns for cross-line detection (e.g. curl on one line, chmod on another).
 */
const DOWNLOAD_MULTILINE_PATTERNS: DetectionPattern[] = [
  {
    id: 'DL_CHMOD_DOWNLOADED',
    pattern: /(curl|wget)\s+\S+[\s\S]{0,100}chmod\s+\+x/g,
    severity: Severity.HIGH,
    title: 'Downloaded file made executable',
    description:
      'A file is downloaded and then made executable with chmod. ' +
      'This is a classic pattern for deploying malicious binaries.',
    recommendation:
      'Review the download source. Making downloaded files executable is a ' +
      'significant security risk.',
  },
];

export class SuspiciousDownloadAnalyzer extends BaseAnalyzer {
  readonly id = 'suspicious-download';
  readonly name = 'Suspicious Download';
  readonly description =
    'Detects download-and-execute chains, trojanized archives, and suspicious binary downloads.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const [relativePath, file] of manifest.files) {
      if (file.binary) continue;

      const matches = this.scanContent(file.content, DOWNLOAD_PATTERNS);
      findings.push(...this.matchesToFindings(matches, relativePath));

      // Also check multiline pattern for chmod
      const multiMatches = this.scanContentMultiline(file.content, DOWNLOAD_MULTILINE_PATTERNS);
      findings.push(...this.matchesToFindings(multiMatches, relativePath));
    }

    return findings;
  }
}
