/**
 * GitHub skill scanner.
 *
 * Clones a GitHub repository to a temp directory, locates all SKILL.md
 * files, runs the scanner on each, and cleans up.
 *
 * Supports:
 *  - Single-skill repos (SKILL.md at root)
 *  - Multi-skill repos (SKILL.md in subdirectories)
 *  - Explicit sub-paths (github.com/owner/repo/tree/branch/path/to/skill)
 *  - Fast SHA lookup via git ls-remote (no clone needed)
 */

import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { scanSkill, findSkillDirectories } from "@adriancodes/skillguard";
import type { ScanResult } from "@adriancodes/skillguard";

export interface ScanGitHubResult {
  result: ScanResult;
  gitSha: string;
  repoUrl: string;
  /** Relative path within the repo, set for multi-skill repos */
  skillPath?: string;
}

/**
 * Parse a GitHub URL into its components.
 * Supports:
 *  - https://github.com/owner/repo
 *  - https://github.com/owner/repo/tree/branch/path/to/skill
 *  - github.com/owner/repo
 */
export function parseGitHubUrl(url: string): {
  repoUrl: string;
  subPath?: string;
} {
  // Normalize: strip trailing slashes, add protocol if missing
  let normalized = url.trim().replace(/\/+$/, "");
  if (!normalized.startsWith("http")) {
    normalized = `https://${normalized}`;
  }

  const parsed = new URL(normalized);
  const parts = parsed.pathname.split("/").filter(Boolean);

  if (parts.length < 2) {
    throw new Error(
      `Invalid GitHub URL: expected at least owner/repo, got "${url}"`,
    );
  }

  const owner = parts[0];
  const repo = parts[1];

  // Validate owner/repo contain only safe characters (alphanumeric, hyphen, dot, underscore)
  if (!/^[\w.-]+$/.test(owner) || !/^[\w.-]+$/.test(repo)) {
    throw new Error(
      `Invalid GitHub owner or repository name in URL: "${url}"`,
    );
  }

  const repoUrl = `https://github.com/${owner}/${repo}`;

  // Check for tree/branch/path format
  if (parts.length > 3 && parts[2] === "tree") {
    // parts[3] = branch, parts[4+] = path
    const subPath = parts.slice(4).join("/");
    return { repoUrl, subPath: subPath || undefined };
  }

  // Check for direct path (no tree/branch)
  if (parts.length > 2 && parts[2] !== "tree") {
    const subPath = parts.slice(2).join("/");
    return { repoUrl, subPath };
  }

  return { repoUrl };
}

/**
 * Resolve the HEAD SHA of a GitHub repo without cloning it.
 * Uses `git ls-remote` which only fetches the ref list — no objects downloaded.
 * Returns null on any error (private repo, network issue, git not available).
 */
export function getRemoteHeadSha(repoUrl: string): string | null {
  try {
    const output = execFileSync(
      "git",
      ["ls-remote", `${repoUrl}.git`, "HEAD"],
      { timeout: 10_000, encoding: "utf-8", stdio: "pipe" },
    );
    // Output format: "abc123...\tHEAD\n"
    const sha = output.split("\t")[0]?.trim();
    return sha?.length === 40 ? sha : null;
  } catch {
    return null;
  }
}

/**
 * Clone a GitHub repo, scan all skills found, and return results.
 * Cleans up the temp directory regardless of success/failure.
 *
 * - If a subPath is given, scans only that directory.
 * - If no subPath and SKILL.md is at repo root, scans root.
 * - If no subPath and no root SKILL.md, uses findSkillDirectories()
 *   to locate all skills in subdirectories (multi-skill repo).
 */
export async function scanGitHubSkill(
  url: string,
): Promise<ScanGitHubResult[]> {
  const { repoUrl, subPath } = parseGitHubUrl(url);

  const tmpDir = mkdtempSync(join(tmpdir(), "skillguard-"));

  try {
    // Shallow clone (depth 1 for speed)
    // Uses execFileSync to prevent shell injection — arguments are passed
    // as an array, not interpolated into a shell command string.
    execFileSync("git", ["clone", "--depth", "1", `${repoUrl}.git`, tmpDir], {
      timeout: 30_000,
      stdio: "pipe",
    });

    // Get git SHA
    const gitSha = execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: tmpDir,
      encoding: "utf-8",
    }).trim();

    // ── Explicit sub-path ──────────────────────────────
    if (subPath) {
      const skillDir = join(tmpDir, subPath);

      if (!existsSync(skillDir)) {
        throw new Error(`Skill path not found in repository: ${subPath}`);
      }

      const skillMdPath = join(skillDir, "SKILL.md");
      if (!existsSync(skillMdPath)) {
        throw new Error(
          `No SKILL.md found at ${subPath}. ` +
            "Ensure the URL points to a directory containing a SKILL.md file.",
        );
      }

      const result = scanSkill(skillDir);
      return [{ result, gitSha, repoUrl, skillPath: subPath }];
    }

    // ── Root SKILL.md ──────────────────────────────────
    if (existsSync(join(tmpDir, "SKILL.md"))) {
      const result = scanSkill(tmpDir);
      return [{ result, gitSha, repoUrl }];
    }

    // ── Multi-skill repo ───────────────────────────────
    const skillDirs = findSkillDirectories(tmpDir);

    if (skillDirs.length === 0) {
      throw new Error(
        "No SKILL.md found at repository root or in any subdirectory. " +
          "Ensure the repository contains at least one SKILL.md file.",
      );
    }

    return skillDirs.map((dir: string) => {
      // Compute path relative to repo root for display purposes
      const skillPath = dir.slice(tmpDir.length + 1);
      const result = scanSkill(dir);
      return { result, gitSha, repoUrl, skillPath };
    });
  } finally {
    // Always clean up
    rmSync(tmpDir, { recursive: true, force: true });
  }
}
