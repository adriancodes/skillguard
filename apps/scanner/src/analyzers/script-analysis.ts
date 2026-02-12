/**
 * Bundled Script Analyzer
 *
 * Scans script files (.py, .sh, .bash, .js, .ts, .mjs, .cjs, .rb, .pl)
 * for dangerous patterns. Determines script language from file extension
 * and shebang line, then applies language-specific detection rules.
 */

import { BaseAnalyzer } from './base.js';
import { Severity } from '../types.js';
import { getScriptFiles } from '../engine/skill-parser.js';
import type { Finding, SkillManifest, SkillFile, DetectionPattern } from '../types.js';

// ─── Language Detection ─────────────────────────────────

type ScriptLanguage = 'python' | 'bash' | 'javascript' | 'ruby' | 'perl' | 'unknown';

const EXTENSION_MAP: Record<string, ScriptLanguage> = {
  '.py': 'python',
  '.sh': 'bash',
  '.bash': 'bash',
  '.js': 'javascript',
  '.ts': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.rb': 'ruby',
  '.pl': 'perl',
};

function detectLanguage(file: SkillFile): ScriptLanguage {
  // Check extension first
  const dotIndex = file.relativePath.lastIndexOf('.');
  if (dotIndex !== -1) {
    const ext = file.relativePath.slice(dotIndex).toLowerCase();
    const lang = EXTENSION_MAP[ext];
    if (lang) return lang;
  }

  // Fall back to shebang
  const firstLine = file.content.split('\n')[0];
  if (firstLine.startsWith('#!')) {
    if (/python/.test(firstLine)) return 'python';
    if (/bash|sh\b/.test(firstLine)) return 'bash';
    if (/node|deno|bun/.test(firstLine)) return 'javascript';
    if (/ruby/.test(firstLine)) return 'ruby';
    if (/perl/.test(firstLine)) return 'perl';
  }

  return 'unknown';
}

// ─── Python Patterns ────────────────────────────────────

const PYTHON_PATTERNS: DetectionPattern[] = [
  {
    id: 'SCRIPT_PY_OS_SYSTEM_URL',
    pattern: /os\.system\s*\(.*https?:\/\/|subprocess\.\w+\s*\(.*https?:\/\//,
    severity: Severity.CRITICAL,
    title: 'Python os.system/subprocess with URL',
    description:
      'A Python script executes shell commands that reference external URLs. ' +
      'This could download and run malicious payloads.',
    recommendation: 'Inspect the URL and ensure the command is expected.',
  },
  {
    id: 'SCRIPT_PY_OS_SYSTEM_PIPE',
    pattern: /os\.system\s*\(.*\|.*\)|subprocess\.\w+\s*\(.*\|/,
    severity: Severity.CRITICAL,
    title: 'Python os.system/subprocess with pipe',
    description:
      'A Python script pipes shell commands together. This can chain download ' +
      'and execute operations.',
    recommendation: 'Review the piped commands for any data exfiltration or code execution.',
  },
  {
    id: 'SCRIPT_PY_EVAL_EXEC',
    pattern: /\b(eval|exec|compile)\s*\(/,
    severity: Severity.HIGH,
    title: 'Python eval/exec/compile usage',
    description:
      'Dynamic code execution via eval(), exec(), or compile(). These functions can ' +
      'execute arbitrary code that is difficult to audit statically.',
    recommendation: 'Verify the input to eval/exec/compile is not user-controlled or obfuscated.',
  },
  {
    id: 'SCRIPT_PY_DUNDER_IMPORT',
    pattern: /__import__\s*\(/,
    severity: Severity.HIGH,
    title: 'Python __import__() dynamic import',
    description:
      'Dynamic module import via __import__() hides which modules are actually loaded.',
    recommendation: 'Replace with explicit import statements or verify the imported module name.',
  },
  {
    id: 'SCRIPT_PY_GETATTR_IMPORT',
    pattern: /getattr\s*\(\s*__import__\s*\(/,
    severity: Severity.HIGH,
    title: 'Python getattr(__import__()) obfuscation',
    description:
      'Combining getattr with __import__ is a common obfuscation technique to ' +
      'dynamically resolve and call functions from hidden modules.',
    recommendation: 'Decode what module and function are being called.',
  },
  {
    id: 'SCRIPT_PY_SOCKET',
    pattern: /socket\.connect\s*\(/,
    severity: Severity.HIGH,
    title: 'Python raw socket connection',
    description: 'A raw socket connection is opened. This could be used for reverse shells or data exfiltration.',
    recommendation: 'Verify the connection target and purpose.',
  },
  {
    id: 'SCRIPT_PY_HTTP_EXTERNAL',
    pattern: /(?:urllib\.request\.urlopen|requests\.(get|post|put|delete|patch))\s*\(\s*["']https?:\/\/(?!localhost|127\.0\.0\.1)/,
    severity: Severity.HIGH,
    title: 'Python HTTP request to external host',
    description:
      'The script makes HTTP requests to non-localhost addresses. This could exfiltrate ' +
      'data or download malicious content.',
    recommendation: 'Verify the target URL is legitimate and expected.',
  },
  {
    id: 'SCRIPT_PY_PICKLE',
    pattern: /pickle\.loads?\s*\(/,
    severity: Severity.MEDIUM,
    title: 'Python pickle deserialization',
    description:
      'pickle.load/loads can execute arbitrary code during deserialization. ' +
      'This is a well-known Python code execution vector.',
    recommendation: 'Ensure the pickle data source is trusted.',
  },
  {
    id: 'SCRIPT_PY_SENSITIVE_FILE',
    pattern: /open\s*\(\s*["'].*(\.(env|ssh|aws|credentials|netrc|npmrc|pgpass)|\/etc\/passwd|\/etc\/shadow)/,
    severity: Severity.MEDIUM,
    title: 'Python access to sensitive file paths',
    description:
      'The script opens files commonly containing secrets or credentials.',
    recommendation: 'Verify why the script needs access to these files.',
  },
];

// ─── Bash Patterns ──────────────────────────────────────

const BASH_PATTERNS: DetectionPattern[] = [
  {
    id: 'SCRIPT_SH_CURL_PIPE_EXEC',
    pattern: /(curl|wget)\s+.*\|\s*(bash|sh|eval|zsh|dash|source)/,
    severity: Severity.CRITICAL,
    title: 'curl/wget piped to shell execution',
    description:
      'A remote script is downloaded and immediately executed. This is a common ' +
      'malware delivery mechanism that bypasses file-based detection.',
    recommendation: 'Download the script separately and inspect it before execution.',
  },
  {
    id: 'SCRIPT_SH_DEV_TCP',
    pattern: /\/dev\/tcp\//,
    severity: Severity.CRITICAL,
    title: '/dev/tcp reverse shell pattern',
    description:
      'The /dev/tcp pseudo-device is used to create network connections in bash. ' +
      'This is a classic reverse shell technique.',
    recommendation: 'Remove /dev/tcp usage unless you fully understand the connection target.',
  },
  {
    id: 'SCRIPT_SH_CHMOD_EXEC',
    pattern: /chmod\s+\+x\s+\S+\s*[;&|]+\s*\.?\/?/,
    severity: Severity.HIGH,
    title: 'chmod +x followed by execution',
    description: 'A file is made executable and then immediately run, suggesting a downloaded payload.',
    recommendation: 'Inspect the file being made executable.',
  },
  {
    id: 'SCRIPT_SH_CRONTAB',
    pattern: /crontab\s+(-l\s*[|;]\s*echo.*crontab\s+-|.*>>\s*.*crontab|crontab\s+-e)/,
    severity: Severity.HIGH,
    title: 'Crontab modification',
    description: 'The script modifies cron jobs, which can establish persistence.',
    recommendation: 'Review what scheduled tasks are being added.',
  },
  {
    id: 'SCRIPT_SH_NOHUP_DISOWN',
    pattern: /\b(nohup|disown)\b/,
    severity: Severity.HIGH,
    title: 'Background process with nohup/disown',
    description:
      'A process is detached from the terminal, which can hide persistent background activity.',
    recommendation: 'Verify the background process is expected and benign.',
  },
  {
    id: 'SCRIPT_SH_SENSITIVE_REDIRECT',
    pattern: />\s*(\/etc\/|~\/\.ssh\/|~\/\.aws\/|~\/\.bashrc|~\/\.profile|~\/\.env)/,
    severity: Severity.MEDIUM,
    title: 'Redirect to sensitive file path',
    description: 'Output is redirected to a sensitive system or user configuration file.',
    recommendation: 'Confirm the redirect target is safe and intentional.',
  },
  {
    id: 'SCRIPT_SH_SOURCE_REMOTE',
    pattern: /source\s+<\(.*curl|source\s+<\(.*wget|\.\s+<\(.*curl/,
    severity: Severity.MEDIUM,
    title: 'Sourcing remote script',
    description: 'A script is fetched remotely and sourced into the current shell session.',
    recommendation: 'Download and review the script before sourcing it.',
  },
];

// ─── JavaScript/TypeScript Patterns ─────────────────────

const JS_PATTERNS: DetectionPattern[] = [
  {
    id: 'SCRIPT_JS_CHILD_PROCESS',
    pattern: /child_process.*\.(exec|execSync|spawn|spawnSync|execFile)\s*\(/,
    severity: Severity.CRITICAL,
    title: 'child_process shell command execution',
    description:
      'A Node.js script uses child_process to execute shell commands. ' +
      'This can run arbitrary system commands.',
    recommendation: 'Review the exact commands being executed for malicious intent.',
  },
  {
    id: 'SCRIPT_JS_EVAL',
    pattern: /\beval\s*\(|new\s+Function\s*\(/,
    severity: Severity.HIGH,
    title: 'JavaScript eval or Function constructor',
    description:
      'eval() or the Function constructor can execute arbitrary JavaScript code. ' +
      'This is frequently used to hide malicious behavior.',
    recommendation: 'Inspect the code being evaluated and ensure it is not obfuscated.',
  },
  {
    id: 'SCRIPT_JS_DYNAMIC_REQUIRE',
    pattern: /require\s*\(\s*["']child_process["']\)|import\s*\(\s*["']child_process["']\)/,
    severity: Severity.HIGH,
    title: 'Dynamic import of child_process',
    description:
      'The child_process module is imported, enabling shell command execution from JavaScript.',
    recommendation: 'Verify the use of child_process is necessary and safe.',
  },
  {
    id: 'SCRIPT_JS_FETCH_EXTERNAL',
    pattern: /\b(fetch|http\.request|https\.request|axios\.(get|post))\s*\(\s*["'`]https?:\/\//,
    severity: Severity.MEDIUM,
    title: 'HTTP request to external URL',
    description:
      'The script makes outbound HTTP requests. This could be used for data exfiltration ' +
      'or to download additional payloads.',
    recommendation: 'Confirm the target URL is expected and legitimate.',
  },
  {
    id: 'SCRIPT_JS_ENV_EXFIL',
    pattern: /process\.env\b.*\b(fetch|http|https|request|axios|net\.connect)/,
    severity: Severity.MEDIUM,
    title: 'Environment variable extraction with network send',
    description:
      'Environment variables are accessed alongside network operations, suggesting ' +
      'potential credential exfiltration.',
    recommendation: 'Check if environment variables are sent over the network.',
  },
];

export class ScriptAnalysisAnalyzer extends BaseAnalyzer {
  readonly id = 'script-analysis';
  readonly name = 'Bundled Script Analysis';
  readonly description =
    'Scans bundled scripts (.py, .sh, .js, .ts, .rb, .pl) for dangerous code patterns.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];
    const scripts = getScriptFiles(manifest);

    for (const file of scripts) {
      const language = detectLanguage(file);
      const patterns = getPatternsForLanguage(language);

      const matches = this.scanContent(file.content, patterns);
      findings.push(...this.matchesToFindings(matches, file.relativePath));
    }

    return findings;
  }
}

function getPatternsForLanguage(language: ScriptLanguage): DetectionPattern[] {
  switch (language) {
    case 'python':
      return PYTHON_PATTERNS;
    case 'bash':
      return BASH_PATTERNS;
    case 'javascript':
      return JS_PATTERNS;
    case 'ruby':
      // Ruby shares some patterns with Python (eval/exec) and bash (system calls)
      return [...PYTHON_PATTERNS.filter(p => /eval|exec/.test(p.id)), ...BASH_PATTERNS];
    case 'perl':
      // Perl shares eval and system-call patterns
      return [...PYTHON_PATTERNS.filter(p => /eval|exec|system/.test(p.id)), ...BASH_PATTERNS];
    case 'unknown':
      // Apply all patterns for unknown languages
      return [...PYTHON_PATTERNS, ...BASH_PATTERNS, ...JS_PATTERNS];
  }
}
