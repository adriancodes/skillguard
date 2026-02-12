/**
 * SKILL.md parser.
 *
 * Parses a SKILL.md file into structured data:
 * - YAML frontmatter extraction and parsing
 * - Dynamic context injection (!`command`) detection
 * - Argument placeholder ($ARGUMENTS, $0, $1) detection
 */

import type { ParsedSkillMd, SkillManifest, SkillFile } from '../types.js';
import { parseFrontmatter } from '../utils/frontmatter.js';
import { collectFiles } from './file-collector.js';

/**
 * Parse a SKILL.md file content into structured data.
 */
export function parseSkillMd(content: string): ParsedSkillMd {
  const { frontmatter, body } = parseFrontmatter(content);
  const dynamicInjections = extractDynamicInjections(body);
  const argumentUsages = extractArgumentUsages(body);

  return {
    raw: content,
    frontmatter,
    body,
    dynamicInjections,
    argumentUsages,
  };
}

/**
 * Build a complete SkillManifest from a path (file or directory).
 */
export function buildManifest(skillPath: string): SkillManifest {
  const collected = collectFiles(skillPath);

  // Find the SKILL.md file
  const skillMdFile = collected.files.get('SKILL.md');
  if (!skillMdFile) {
    // Try to find it as the only .md file or the input file itself
    const mdFiles = [...collected.files.values()].filter(
      f => f.relativePath.endsWith('.md') && !f.binary
    );

    if (mdFiles.length === 1) {
      // Single md file — treat as SKILL.md
      const parsed = parseSkillMd(mdFiles[0].content);
      return {
        path: skillPath,
        skillMd: parsed,
        files: collected.files,
        hasScripts: collected.hasScripts,
        hasReferences: collected.hasReferences,
        hasAssets: collected.hasAssets,
        warnings: collected.warnings,
      };
    }

    // No SKILL.md found — return empty manifest
    return {
      path: skillPath,
      skillMd: {
        raw: '',
        frontmatter: { raw: '', data: {} },
        body: '',
        dynamicInjections: [],
        argumentUsages: [],
      },
      files: collected.files,
      hasScripts: collected.hasScripts,
      hasReferences: collected.hasReferences,
      hasAssets: collected.hasAssets,
      warnings: collected.warnings,
    };
  }

  const parsed = parseSkillMd(skillMdFile.content);

  return {
    path: skillPath,
    skillMd: parsed,
    files: collected.files,
    hasScripts: collected.hasScripts,
    hasReferences: collected.hasReferences,
    hasAssets: collected.hasAssets,
    warnings: collected.warnings,
  };
}

/**
 * Extract all !`command` dynamic context injections from markdown body.
 * These execute shell commands during preprocessing before the LLM sees the skill.
 */
function extractDynamicInjections(body: string): Array<{ command: string; line: number }> {
  const results: Array<{ command: string; line: number }> = [];
  const lines = body.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // Match !`command` pattern — the ! must be at start or after whitespace/punctuation
    const regex = /(?:^|[\s(,])!\`([^`]+)\`/g;
    let match;
    while ((match = regex.exec(line)) !== null) {
      results.push({
        command: match[1],
        line: i + 1, // 1-based
      });
    }
  }

  return results;
}

/**
 * Extract all argument placeholder usages ($ARGUMENTS, $0, $1, etc.)
 */
function extractArgumentUsages(body: string): Array<{ placeholder: string; line: number; context: string }> {
  const results: Array<{ placeholder: string; line: number; context: string }> = [];
  const lines = body.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    // $ARGUMENTS
    if (line.includes('$ARGUMENTS')) {
      results.push({
        placeholder: '$ARGUMENTS',
        line: i + 1,
        context: line.trim(),
      });
    }

    // $0, $1, $2, etc.
    const numRegex = /\$(\d+)/g;
    let match;
    while ((match = numRegex.exec(line)) !== null) {
      results.push({
        placeholder: match[0],
        line: i + 1,
        context: line.trim(),
      });
    }
  }

  return results;
}

/**
 * Get all markdown (.md) files from the manifest, excluding SKILL.md itself.
 */
export function getMarkdownFiles(manifest: SkillManifest): SkillFile[] {
  return [...manifest.files.values()].filter(
    f => f.relativePath.endsWith('.md') && f.relativePath !== 'SKILL.md' && !f.binary
  );
}

/**
 * Get all script files from the manifest.
 */
export function getScriptFiles(manifest: SkillManifest): SkillFile[] {
  const scriptExtensions = new Set(['.py', '.sh', '.bash', '.js', '.ts', '.mjs', '.cjs', '.rb', '.pl']);
  return [...manifest.files.values()].filter(f => {
    if (f.binary) return false;
    const ext = f.relativePath.split('.').pop()?.toLowerCase();
    if (ext && scriptExtensions.has(`.${ext}`)) return true;
    // Also check shebang lines
    if (f.content.startsWith('#!')) return true;
    return false;
  });
}

/**
 * Get files in the references/ directory.
 */
export function getReferenceFiles(manifest: SkillManifest): SkillFile[] {
  return [...manifest.files.values()].filter(
    f => (f.relativePath.startsWith('references/') || f.relativePath.startsWith('reference/')) && !f.binary
  );
}
