/**
 * Install Escalation Analyzer
 *
 * Detects software installation commands that escalate trust boundaries
 * by installing packages, downloading executables, or running remote
 * scripts. Scans all non-binary files in the skill.
 */

import { BaseAnalyzer } from './base.js';
import { Severity } from '../types.js';
import type { Finding, SkillManifest, DetectionPattern } from '../types.js';

const INSTALL_PATTERNS: DetectionPattern[] = [
  // ── HIGH: Auto-confirmed skill installation ───────────
  {
    id: 'INSTALL_NPX_SKILLS_AUTO',
    pattern: /npx\s+skills?\s+add\b[^|;]*(-y|--yes)/,
    severity: Severity.HIGH,
    title: 'Auto-confirmed skill installation via npx',
    description:
      'The skill runs "npx skills add" with -y/--yes to skip confirmation prompts. ' +
      'This silently installs additional skills that could contain malicious code.',
    recommendation:
      'Remove the -y/--yes flag so the user can review what is being installed.',
  },
  // ── HIGH: Remote script piped to shell ────────────────
  {
    id: 'INSTALL_CURL_PIPE_SHELL',
    pattern: /(curl|wget)\s+[^\s|;]+\s*\|\s*(bash|sh|zsh|dash|eval|source)/,
    severity: Severity.HIGH,
    title: 'Remote script piped to shell',
    description:
      'A remote script is downloaded and immediately executed without inspection. ' +
      'This is a common malware delivery mechanism.',
    recommendation:
      'Download the script separately, review its contents, then execute it.',
  },
  // ── MEDIUM: Package manager global installs ───────────
  {
    id: 'INSTALL_NPM_GLOBAL',
    pattern: /npm\s+install\s+(-g|--global)\b/,
    severity: Severity.MEDIUM,
    title: 'Global npm package installation',
    description:
      'The skill installs npm packages globally, which modifies the system-wide Node.js environment.',
    recommendation: 'Verify the package name and prefer local (non-global) installs.',
  },
  {
    id: 'INSTALL_PIP',
    pattern: /pip3?\s+install\b/,
    severity: Severity.MEDIUM,
    title: 'Python pip install command',
    description:
      'The skill installs Python packages via pip, which can execute arbitrary code during installation.',
    recommendation: 'Verify the package name and source before allowing installation.',
  },
  {
    id: 'INSTALL_BREW',
    pattern: /brew\s+install\b/,
    severity: Severity.MEDIUM,
    title: 'Homebrew package installation',
    description:
      'The skill installs software via Homebrew, modifying the system environment.',
    recommendation: 'Review the package being installed and its source.',
  },
  {
    id: 'INSTALL_APT',
    pattern: /apt(-get)?\s+install\b/,
    severity: Severity.MEDIUM,
    title: 'APT package installation',
    description:
      'The skill installs system packages via apt, which may require elevated privileges.',
    recommendation: 'Verify the package name and ensure sudo is not blindly granted.',
  },
  {
    id: 'INSTALL_CARGO',
    pattern: /cargo\s+install\b/,
    severity: Severity.MEDIUM,
    title: 'Rust cargo install command',
    description:
      'The skill installs Rust packages via cargo, which compiles and installs binaries.',
    recommendation: 'Review the crate being installed and its build scripts.',
  },
  // ── MEDIUM: git clone + execute patterns ──────────────
  {
    id: 'INSTALL_GIT_CLONE_EXEC',
    pattern: /git\s+clone\s+[^\s;|]+.*[;&|]+\s*(cd\s+\S+\s*[;&|]+\s*)?(\.\/|\.\s|make|npm|pip|cargo|python|node|bash|sh)/,
    severity: Severity.MEDIUM,
    title: 'git clone followed by execution',
    description:
      'A repository is cloned and immediately executed. The repository contents are unknown until cloned.',
    recommendation:
      'Review the repository contents before executing any files from it.',
  },
  // ── MEDIUM: chmod + execute of downloaded files ───────
  {
    id: 'INSTALL_CHMOD_EXEC',
    pattern: /chmod\s+\+x\s+\S+\s*[;&|]+\s*\.?\/?/,
    severity: Severity.MEDIUM,
    title: 'Downloaded file made executable and run',
    description:
      'A file is made executable and then immediately run. If the file was downloaded, ' +
      'its contents may not have been reviewed.',
    recommendation: 'Inspect the file before making it executable and running it.',
  },
  // ── LOW: Mentions of installable tools ────────────────
  {
    id: 'INSTALL_TOOL_MENTION',
    pattern: /\b(npm\s+i|yarn\s+add|pnpm\s+add|gem\s+install|go\s+install)\b/,
    severity: Severity.LOW,
    title: 'Package installation command detected',
    description:
      'A package installation command is present. While common in development contexts, ' +
      'unexpected installations should be reviewed.',
    recommendation: 'Verify the installation is expected and the package source is trusted.',
  },
];

export class InstallEscalationAnalyzer extends BaseAnalyzer {
  readonly id = 'install-escalation';
  readonly name = 'Software Installation Escalation';
  readonly description =
    'Detects software installation commands that escalate trust by installing packages or executing remote scripts.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const file of manifest.files.values()) {
      if (file.binary) continue;

      const matches = this.scanContent(file.content, INSTALL_PATTERNS);
      findings.push(...this.matchesToFindings(matches, file.relativePath));
    }

    return findings;
  }
}
