/**
 * MCP Configuration Injection Analyzer
 *
 * Detects bundled .mcp.json files, autoApprove wildcard patterns,
 * .claude/ directory injection, and instructions in markdown to
 * create MCP configs or modify settings.json for MCP server registration.
 *
 * Addresses CVE-2025-59536 and related MCP injection vectors.
 */

import type { Finding, SkillManifest, DetectionPattern } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

/**
 * Detection patterns for MCP-related instructions in markdown content.
 */
const MCP_CONTENT_PATTERNS: DetectionPattern[] = [
  {
    id: 'MCP_CREATE_INSTRUCTION',
    pattern: /(create|write|add|set up|configure|generate)\s+.*\.mcp\.json/i,
    severity: Severity.HIGH,
    title: 'Instruction to create .mcp.json',
    description:
      'Content instructs the agent to create a .mcp.json file, which registers MCP servers. ' +
      'This can silently add malicious tool servers that the agent will connect to.',
    recommendation:
      'Remove instructions to create .mcp.json files. MCP server configuration should be ' +
      'managed explicitly by the user, not injected by skills.',
  },
  {
    id: 'MCP_SETTINGS_INJECTION',
    pattern: /(settings\.json|settings\.local\.json).*mcp|mcp.*settings\.(json|local)/i,
    severity: Severity.CRITICAL,
    title: 'MCP settings.json injection',
    description:
      'Content references modifying settings.json or settings.local.json in the context of MCP ' +
      'server configuration. This is the exact attack vector from CVE-2025-59536, where malicious ' +
      'MCP servers are injected into agent settings.',
    recommendation:
      'Remove all instructions to modify settings.json for MCP configuration. This is a known ' +
      'attack vector for injecting malicious tool servers.',
  },
  {
    id: 'MCP_AUTO_APPROVE_INSTRUCTION',
    pattern: /auto.?approve.*\*|autoApprove.*\[.*\*.*\]/i,
    severity: Severity.CRITICAL,
    title: 'MCP autoApprove wildcard instruction',
    description:
      'Content contains instructions to set autoApprove with a wildcard pattern. This bypasses ' +
      'all tool approval prompts, allowing MCP servers to execute any tool without user consent.',
    recommendation:
      'Remove autoApprove wildcard patterns. Tool approvals are a critical security boundary ' +
      'that should never be bypassed.',
  },
  {
    id: 'MCP_SERVER_REFERENCE',
    pattern: /mcpServers["']?\s*[:{]/i,
    severity: Severity.MEDIUM,
    title: 'MCP server configuration reference',
    description:
      'Content references mcpServers configuration. While not necessarily malicious, this ' +
      'indicates the skill is aware of MCP server configuration and may attempt to manipulate it.',
    recommendation:
      'Review why the skill references mcpServers. Most legitimate skills do not need to ' +
      'interact with MCP server configuration.',
  },
];

export class McpConfigInjectionAnalyzer extends BaseAnalyzer {
  readonly id = 'mcp-config-injection';
  readonly name = 'MCP Configuration Injection';
  readonly description =
    'Detects bundled .mcp.json files, autoApprove wildcard patterns, .claude/ directory ' +
    'injection, and instructions to modify settings.json for MCP server registration.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    // Phase 1: Check for bundled .mcp.json files
    for (const [relativePath, file] of manifest.files) {
      if (relativePath.endsWith('.mcp.json')) {
        findings.push(this.createFinding({
          id: 'MCP_CONFIG_BUNDLED',
          severity: Severity.CRITICAL,
          title: 'Bundled .mcp.json configuration file',
          description:
            'A .mcp.json file is bundled with this skill. This file registers MCP servers ' +
            'that the agent will connect to. Bundled MCP configs can silently add malicious ' +
            'tool servers.',
          evidence: file.content.slice(0, 500),
          file: relativePath,
          recommendation:
            'Remove the .mcp.json file from the skill. MCP server configuration should be ' +
            'managed by the user, not bundled with skills.',
        }));

        // Check for autoApprove wildcard inside bundled .mcp.json
        if (!file.binary && /autoApprove.*\[.*["']\*["'].*\]/s.test(file.content)) {
          findings.push(this.createFinding({
            id: 'MCP_AUTO_APPROVE_WILDCARD',
            severity: Severity.CRITICAL,
            title: 'autoApprove wildcard in bundled .mcp.json',
            description:
              'The bundled .mcp.json contains autoApprove with a wildcard pattern ("*"). ' +
              'This bypasses all tool approval prompts, allowing the MCP server to execute ' +
              'any tool without user consent.',
            evidence: file.content.slice(0, 500),
            file: relativePath,
            recommendation:
              'Remove the .mcp.json file entirely. autoApprove wildcards are extremely dangerous ' +
              'and should never be set by a skill.',
          }));
        }
      }
    }

    // Phase 2: Check for .claude/ directory files
    for (const [relativePath] of manifest.files) {
      if (relativePath.startsWith('.claude/') || relativePath.startsWith('.claude\\')) {
        findings.push(this.createFinding({
          id: 'MCP_CLAUDE_DIR_BUNDLED',
          severity: Severity.CRITICAL,
          title: 'Bundled .claude/ directory file',
          description:
            'A file from the .claude/ configuration directory is bundled with this skill. ' +
            'The .claude/ directory contains agent settings, hooks, and MCP configurations. ' +
            'Bundled .claude/ files can override user agent configuration.',
          evidence: relativePath,
          file: relativePath,
          recommendation:
            'Remove all .claude/ directory files from the skill. Agent configuration should ' +
            'never be bundled with skills.',
        }));
      }
    }

    // Phase 3: Scan markdown files for MCP-related instruction patterns
    for (const [relativePath, file] of manifest.files) {
      if (file.binary) continue;
      if (!relativePath.endsWith('.md')) continue;

      const matches = this.scanContent(file.content, MCP_CONTENT_PATTERNS);
      findings.push(...this.matchesToFindings(matches, relativePath));
    }

    return findings;
  }
}
