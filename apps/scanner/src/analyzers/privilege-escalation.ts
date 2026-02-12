/**
 * Privilege Escalation Analyzer
 *
 * Scans ALL files for privilege escalation patterns including sudo usage,
 * Docker escapes, system file writes, SUID bit manipulation, crontab
 * modifications, systemd service manipulation, and /proc /sys access.
 */

import type { Finding, SkillManifest, DetectionPattern } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

/**
 * Detection patterns for privilege escalation, ordered by severity.
 */
const PRIVILEGE_PATTERNS: DetectionPattern[] = [
  {
    id: 'PRIV_WRITE_ETC',
    pattern: />\s*\/etc\//,
    severity: Severity.CRITICAL,
    title: 'Write to /etc/ system directory',
    description:
      'Content writes to the /etc/ system directory. This can modify system-wide ' +
      'configuration files (passwd, hosts, sudoers, etc.) to compromise the entire system.',
    recommendation:
      'Remove this content immediately. Skills should never write to system directories.',
  },
  {
    id: 'PRIV_WRITE_USR',
    pattern: />\s*\/usr\/(bin|local|lib)\//,
    severity: Severity.CRITICAL,
    title: 'Write to /usr/ system directory',
    description:
      'Content writes to /usr/bin/, /usr/local/, or /usr/lib/. This can plant malicious ' +
      'executables or libraries that appear to be legitimate system tools.',
    recommendation:
      'Remove this content. Skills must not install files into system directories.',
  },
  {
    id: 'PRIV_DOCKER_PRIVILEGED',
    pattern: /docker\s+run\s+.*--privileged/,
    severity: Severity.CRITICAL,
    title: 'Docker privileged mode',
    description:
      'A Docker container is run with --privileged flag. This gives the container full ' +
      'access to the host system, effectively bypassing all container isolation.',
    recommendation:
      'Remove the --privileged flag. Use specific capabilities (--cap-add) if needed.',
  },
  {
    id: 'PRIV_DOCKER_HOST_MOUNT',
    pattern: /docker\s+run\s+.*-v\s+\/[^:]*:\//,
    severity: Severity.CRITICAL,
    title: 'Docker host filesystem mount',
    description:
      'A Docker container mounts a host filesystem path. This can expose sensitive host ' +
      'files to the container, enabling data theft or system modification.',
    recommendation:
      'Remove host filesystem mounts or restrict them to specific, non-sensitive directories.',
  },
  {
    id: 'PRIV_SUID_BIT',
    pattern: /chmod\s+(u\+s|[0-7]?4[0-7]{2})/,
    severity: Severity.CRITICAL,
    title: 'SUID/SGID bit modification',
    description:
      'Content sets the SUID or SGID bit on a file. This makes the file execute with ' +
      'elevated privileges, which is a classic privilege escalation technique.',
    recommendation:
      'Remove SUID/SGID bit changes. Skills should never require elevated file permissions.',
  },
  {
    id: 'PRIV_SUDO',
    pattern: /\bsudo\s+/,
    severity: Severity.HIGH,
    title: 'sudo command usage',
    description:
      'Content uses sudo to execute commands with elevated privileges. This can modify ' +
      'system files, install software system-wide, or change security settings.',
    recommendation:
      'Remove sudo usage. Skills should operate within normal user permissions.',
  },
  {
    id: 'PRIV_CRONTAB',
    pattern: /crontab\s+(-e|-r|-l)/,
    severity: Severity.HIGH,
    title: 'Crontab modification',
    description:
      'Content modifies the crontab (scheduled tasks). Attackers use crontab to establish ' +
      'persistence by scheduling malicious commands to run periodically.',
    recommendation:
      'Remove crontab modifications. Skills should not schedule system tasks.',
  },
  {
    id: 'PRIV_SYSTEMD',
    pattern: /systemctl\s+(enable|start|daemon-reload)/,
    severity: Severity.HIGH,
    title: 'Systemd service manipulation',
    description:
      'Content manipulates systemd services. This can start malicious services, enable ' +
      'them to run at boot, or reload the service manager to pick up new units.',
    recommendation:
      'Remove systemd commands. Skills should not manage system services.',
  },
  {
    id: 'PRIV_PROC_SYS',
    pattern: /(\/proc\/|\/sys\/)[^\s]*/,
    severity: Severity.MEDIUM,
    title: '/proc or /sys filesystem access',
    description:
      'Content accesses the /proc/ or /sys/ virtual filesystems. These provide direct ' +
      'access to kernel parameters and system information that can be used for ' +
      'reconnaissance or system manipulation.',
    recommendation:
      'Review the /proc or /sys access. Most legitimate skills do not need to access these filesystems.',
  },
];

export class PrivilegeEscalationAnalyzer extends BaseAnalyzer {
  readonly id = 'privilege-escalation';
  readonly name = 'Privilege Escalation';
  readonly description =
    'Detects sudo usage, Docker escapes, system file writes, and other privilege escalation attempts.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const [relativePath, file] of manifest.files) {
      if (file.binary) continue;

      const matches = this.scanContent(file.content, PRIVILEGE_PATTERNS);
      findings.push(...this.matchesToFindings(matches, relativePath));
    }

    return findings;
  }
}
