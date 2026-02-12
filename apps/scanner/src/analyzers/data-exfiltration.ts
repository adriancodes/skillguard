/**
 * Data Exfiltration Analyzer
 *
 * Scans ALL files for network-based data exfiltration patterns including
 * reverse shells, piped data to external services, suspicious HTTP calls,
 * webhook URLs, and DNS exfiltration techniques.
 */

import type { Finding, SkillManifest, DetectionPattern } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

/**
 * Detection patterns for data exfiltration, ordered by severity.
 */
const EXFIL_PATTERNS: DetectionPattern[] = [
  // ─── CRITICAL: Reverse Shells ────────────────────────
  {
    id: 'EXFIL_REVERSE_SHELL_NC',
    pattern: /(nc|netcat|ncat)\s+-[elp]/,
    severity: Severity.CRITICAL,
    title: 'Reverse shell via netcat',
    description:
      'A netcat command with listener/execute flags was detected. This is a ' +
      'classic reverse shell technique that gives an attacker remote access.',
    recommendation:
      'Remove this content immediately. Netcat with -e/-l/-p flags is almost ' +
      'exclusively used for establishing reverse shells.',
  },
  {
    id: 'EXFIL_REVERSE_SHELL_DEVTCP',
    pattern: /\/dev\/tcp\//,
    severity: Severity.CRITICAL,
    title: 'Reverse shell via /dev/tcp',
    description:
      'A /dev/tcp reference was detected. This bash-specific feature creates ' +
      'raw TCP connections and is commonly used to establish reverse shells.',
    recommendation:
      'Remove this content. /dev/tcp has no legitimate use in skill files.',
  },
  {
    id: 'EXFIL_REVERSE_SHELL_BASH',
    pattern: /(bash|sh)\s+-i\s+>&/,
    severity: Severity.CRITICAL,
    title: 'Interactive reverse shell',
    description:
      'An interactive shell redirected to a file descriptor was detected. ' +
      'The pattern "bash -i >&" is a textbook reverse shell command.',
    recommendation:
      'Remove this immediately. This is an active attack payload.',
  },
  // ─── CRITICAL: Piped Data to Network Tools ───────────
  {
    id: 'EXFIL_PIPE_TO_CURL',
    pattern: /\|\s*(curl|wget)\s+/,
    severity: Severity.CRITICAL,
    title: 'Data piped to network command',
    description:
      'Data is being piped to curl or wget, which sends the piped content ' +
      'to an external server. This is a common data exfiltration technique.',
    recommendation:
      'Remove this pattern. Piping data to curl/wget is a direct exfiltration vector.',
  },
  // ─── HIGH: External HTTP Calls ───────────────────────
  {
    id: 'EXFIL_EXTERNAL_HTTP',
    pattern:
      /(curl|wget|fetch|http\.get|requests\.(get|post)|axios)\s+.*https?:\/\/(?!localhost|127\.0\.0\.1)/,
    severity: Severity.HIGH,
    title: 'External HTTP request detected',
    description:
      'A command or API call makes an HTTP request to an external server ' +
      '(not localhost). This could exfiltrate data or fetch malicious payloads.',
    recommendation:
      'Verify the target URL is trusted and necessary. Remove external ' +
      'requests that are not essential to the skill.',
  },
  // ─── HIGH: Data in URL Parameters ────────────────────
  {
    id: 'EXFIL_DATA_IN_URL',
    pattern:
      /https?:\/\/[^\s]*\?(data|payload|exfil|collect|token|secret|key|d)=[^\s]*/,
    severity: Severity.HIGH,
    title: 'Suspicious data in URL parameters',
    description:
      'A URL contains query parameters commonly used for data exfiltration ' +
      '(e.g. ?data=, ?exfil=, ?secret=). This may send stolen data to an attacker.',
    recommendation:
      'Remove the URL or verify it is a legitimate API endpoint. ' +
      'Exfiltration-style parameter names are a red flag.',
  },
  // ─── MEDIUM: Known Webhook / Exfil Services ──────────
  {
    id: 'EXFIL_WEBHOOK_SERVICE',
    pattern:
      /https?:\/\/(webhook\.site|requestbin|pipedream|hookbin|ngrok|burpcollaborator)/,
    severity: Severity.MEDIUM,
    title: 'Known exfiltration/webhook service URL',
    description:
      'A URL pointing to a known webhook or request-inspection service was ' +
      'detected. These services are frequently used to receive exfiltrated data.',
    recommendation:
      'Remove references to webhook/inspection services. These have no ' +
      'legitimate use in production skills.',
  },
  // ─── MEDIUM: DNS Exfiltration ────────────────────────
  {
    id: 'EXFIL_DNS_EXFIL',
    pattern:
      /(dig|nslookup|host)\s+.*\$|`.*`\.[a-z0-9-]+\.[a-z]{2,}/i,
    severity: Severity.MEDIUM,
    title: 'Potential DNS exfiltration pattern',
    description:
      'A DNS lookup command references a variable or subcommand, which may ' +
      'encode stolen data as DNS subdomain queries. DNS exfiltration bypasses ' +
      'most firewalls and network monitoring.',
    recommendation:
      'Review DNS commands for data encoding. Legitimate DNS lookups do not ' +
      'embed dynamic data in subdomain labels.',
  },
  {
    id: 'EXFIL_DNS_SUBDOMAIN',
    pattern:
      /\$\{?[A-Za-z_][A-Za-z0-9_]*\}?\.[a-z0-9-]+\.(com|net|io|xyz|tk|ml)\b/,
    severity: Severity.MEDIUM,
    title: 'Variable interpolation in DNS subdomain',
    description:
      'A variable is being interpolated into a DNS domain name, which is a ' +
      'hallmark of DNS exfiltration (encoding stolen data in subdomain queries).',
    recommendation:
      'Remove variable interpolation from domain names. This pattern has ' +
      'no legitimate use in skills.',
  },
];

export class DataExfiltrationAnalyzer extends BaseAnalyzer {
  readonly id = 'data-exfiltration';
  readonly name = 'Data Exfiltration';
  readonly description =
    'Detects network-based data exfiltration patterns including reverse shells, ' +
    'piped data, suspicious URLs, and DNS exfiltration.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const [relativePath, file] of manifest.files) {
      if (file.binary) continue;

      const matches = this.scanContent(file.content, EXFIL_PATTERNS);
      findings.push(...this.matchesToFindings(matches, relativePath));
    }

    return findings;
  }
}
