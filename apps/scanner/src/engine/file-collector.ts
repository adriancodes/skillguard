/**
 * File collector for skill directories.
 *
 * Discovers SKILL.md files and recursively reads all bundled resources
 * (scripts/, references/, assets/, examples/) into a SkillManifest.
 */

import { readFileSync, readdirSync, statSync, realpathSync } from 'node:fs';
import { join, relative, extname, basename } from 'node:path';
import type { SkillFile } from '../types.js';

/** File extensions considered binary (won't read content) */
const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.ico', '.webp',
  '.ttf', '.otf', '.woff', '.woff2', '.eot',
  '.pdf', '.zip', '.gz', '.tar', '.rar', '.7z',
  '.mp3', '.mp4', '.wav', '.ogg', '.avi', '.mov',
  '.exe', '.dll', '.so', '.dylib',
  '.pyc', '.pyo', '.class',
  '.sqlite', '.db',
]);

/** Max file size to read (1MB) */
const MAX_FILE_SIZE = 1024 * 1024;

/** Max total size across all files (10MB) */
const MAX_TOTAL_SIZE = 10 * 1024 * 1024;

/** Directories to skip during collection (VCS, deps, caches) */
const SKIP_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.venv', '.tox']);

export interface CollectedFiles {
  /** All files found, keyed by relative path */
  files: Map<string, SkillFile>;
  /** Whether scripts/ directory exists */
  hasScripts: boolean;
  /** Whether references/ directory exists */
  hasReferences: boolean;
  /** Whether assets/ directory exists */
  hasAssets: boolean;
  /** Warnings generated during collection */
  warnings: string[];
}

/**
 * Collect all files from a skill directory or single SKILL.md file.
 */
export function collectFiles(skillPath: string): CollectedFiles {
  const files = new Map<string, SkillFile>();
  const warnings: string[] = [];
  let totalSize = 0;

  const stat = statSync(skillPath);
  const isDirectory = stat.isDirectory();
  const rootDir = isDirectory ? skillPath : join(skillPath, '..');

  if (!isDirectory) {
    // Single file — treat as standalone SKILL.md
    const content = readFileSync(skillPath, 'utf-8');
    files.set(basename(skillPath), {
      relativePath: basename(skillPath),
      absolutePath: skillPath,
      content,
      binary: false,
      size: stat.size,
    });

    return {
      files,
      hasScripts: false,
      hasReferences: false,
      hasAssets: false,
      warnings,
    };
  }

  // Track resolved roots for symlink validation: the root itself
  // plus any symlinked subdirectories we enter are all valid roots.
  const resolvedRoots = new Set<string>();
  try { resolvedRoots.add(realpathSync(rootDir)); } catch { /* ignore */ }

  // Directory — recursively collect all files
  const collectRecursive = (dirPath: string) => {
    let entries: string[];
    try {
      entries = readdirSync(dirPath);
    } catch {
      warnings.push(`Cannot read directory: ${dirPath}`);
      return;
    }

    for (const entry of entries) {
      if (SKIP_DIRS.has(entry)) {
        continue;
      }

      const fullPath = join(dirPath, entry);
      let entryStat;
      try {
        entryStat = statSync(fullPath);
      } catch {
        warnings.push(`Cannot stat: ${fullPath}`);
        continue;
      }

      if (entryStat.isDirectory()) {
        // If this directory is a symlink, register its resolved path
        // as a valid root so files inside it pass the escape check
        try {
          const resolvedDir = realpathSync(fullPath);
          if (resolvedDir !== fullPath) resolvedRoots.add(resolvedDir);
        } catch { /* ignore — collectRecursive will handle errors */ }
        collectRecursive(fullPath);
        continue;
      }

      if (!entryStat.isFile()) continue;

      const relPath = relative(rootDir, fullPath);

      // Symlink traversal protection: verify file stays within a valid root
      // (the scan root itself or any symlinked subdirectory we entered)
      try {
        const realPath = realpathSync(fullPath);
        const insideValidRoot = [...resolvedRoots].some(
          root => realPath.startsWith(root + '/') || realPath === root
        );
        if (!insideValidRoot) {
          warnings.push(`Symlink escape detected: ${relPath} points outside skill directory`);
          continue;
        }
      } catch {
        warnings.push(`Cannot resolve path: ${relPath}`);
        continue;
      }

      const ext = extname(entry).toLowerCase();
      const isBinary = BINARY_EXTENSIONS.has(ext);

      // Check size limits
      if (entryStat.size > MAX_FILE_SIZE) {
        warnings.push(`File exceeds 1MB limit, skipping content: ${relPath} (${(entryStat.size / 1024 / 1024).toFixed(1)}MB)`);
        files.set(relPath, {
          relativePath: relPath,
          absolutePath: fullPath,
          content: '',
          binary: true,
          size: entryStat.size,
        });
        continue;
      }

      totalSize += entryStat.size;
      if (totalSize > MAX_TOTAL_SIZE) {
        warnings.push(`Total size exceeds 10MB limit, skipping remaining files from: ${relPath}`);
        break;
      }

      let content = '';
      if (!isBinary) {
        try {
          content = readFileSync(fullPath, 'utf-8');
        } catch {
          warnings.push(`Cannot read file: ${relPath}`);
          content = '';
        }
      }

      files.set(relPath, {
        relativePath: relPath,
        absolutePath: fullPath,
        content,
        binary: isBinary,
        size: entryStat.size,
      });
    }
  };

  collectRecursive(rootDir);

  // Derive directory flags from already-collected file paths
  let hasScripts = false;
  let hasReferences = false;
  let hasAssets = false;
  for (const relPath of files.keys()) {
    if (!hasScripts && relPath.startsWith('scripts/')) hasScripts = true;
    if (!hasReferences && (relPath.startsWith('references/') || relPath.startsWith('reference/'))) hasReferences = true;
    if (!hasAssets && relPath.startsWith('assets/')) hasAssets = true;
    if (hasScripts && hasReferences && hasAssets) break;
  }

  return { files, hasScripts, hasReferences, hasAssets, warnings };
}

/**
 * Find all skill directories within a parent directory.
 * A skill directory is any directory containing a SKILL.md file.
 */
export function findSkillDirectories(parentDir: string): string[] {
  const skillDirs: string[] = [];

  const searchDir = (dirPath: string, depth: number) => {
    if (depth > 5) return; // Don't recurse too deep

    let entries: string[];
    try {
      entries = readdirSync(dirPath);
    } catch {
      return;
    }

    // Check if this directory has a SKILL.md
    if (entries.includes('SKILL.md')) {
      skillDirs.push(dirPath);
      return; // Don't recurse into skill directories
    }

    // Recurse into subdirectories
    for (const entry of entries) {
      if (entry.startsWith('.') || entry === 'node_modules') continue;
      const fullPath = join(dirPath, entry);
      try {
        if (statSync(fullPath).isDirectory()) {
          searchDir(fullPath, depth + 1);
        }
      } catch {
        // Skip inaccessible directories
      }
    }
  };

  searchDir(parentDir, 0);
  return skillDirs.sort();
}
