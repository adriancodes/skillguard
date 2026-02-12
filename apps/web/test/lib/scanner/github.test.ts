import { describe, it, expect } from "vitest";
import { parseGitHubUrl, getRemoteHeadSha } from "@/lib/scanner/github";

// ─── parseGitHubUrl ───────────────────────────────────────────────────────────

describe("parseGitHubUrl", () => {
  describe("basic repo URLs", () => {
    it("parses owner/repo with https protocol", () => {
      const result = parseGitHubUrl("https://github.com/owner/repo");
      expect(result).toEqual({
        repoUrl: "https://github.com/owner/repo",
        subPath: undefined,
      });
    });

    it("parses owner/repo without protocol", () => {
      const result = parseGitHubUrl("github.com/owner/repo");
      expect(result).toEqual({
        repoUrl: "https://github.com/owner/repo",
        subPath: undefined,
      });
    });

    it("strips trailing slashes", () => {
      const result = parseGitHubUrl("https://github.com/owner/repo///");
      expect(result).toEqual({
        repoUrl: "https://github.com/owner/repo",
        subPath: undefined,
      });
    });

    it("accepts hyphenated and dotted names", () => {
      const result = parseGitHubUrl("https://github.com/my-org/my.repo");
      expect(result).toEqual({
        repoUrl: "https://github.com/my-org/my.repo",
        subPath: undefined,
      });
    });
  });

  describe("tree/branch/path URLs", () => {
    it("extracts subPath from tree URL with path", () => {
      const result = parseGitHubUrl(
        "https://github.com/owner/repo/tree/main/skills/my-skill",
      );
      expect(result.repoUrl).toBe("https://github.com/owner/repo");
      expect(result.subPath).toBe("skills/my-skill");
    });

    it("returns no subPath when tree URL has no path after branch", () => {
      const result = parseGitHubUrl(
        "https://github.com/owner/repo/tree/main",
      );
      expect(result.repoUrl).toBe("https://github.com/owner/repo");
      expect(result.subPath).toBeUndefined();
    });

    it("handles deep nested paths", () => {
      const result = parseGitHubUrl(
        "https://github.com/owner/repo/tree/main/a/b/c/skill",
      );
      expect(result.subPath).toBe("a/b/c/skill");
    });
  });

  describe("direct sub-path URLs (no tree/branch)", () => {
    it("treats extra path segments as subPath", () => {
      const result = parseGitHubUrl(
        "https://github.com/owner/repo/skills/my-skill",
      );
      expect(result.repoUrl).toBe("https://github.com/owner/repo");
      expect(result.subPath).toBe("skills/my-skill");
    });
  });

  describe("error cases", () => {
    it("throws on URL with only owner (no repo)", () => {
      expect(() => parseGitHubUrl("https://github.com/owner")).toThrow(
        "Invalid GitHub URL",
      );
    });

    it("throws on owner with special chars", () => {
      expect(() =>
        parseGitHubUrl("https://github.com/owner!/repo"),
      ).toThrow("Invalid GitHub");
    });

    it("throws on repo with special chars", () => {
      expect(() =>
        parseGitHubUrl("https://github.com/owner/repo!name"),
      ).toThrow("Invalid GitHub");
    });
  });
});

// ─── getRemoteHeadSha ─────────────────────────────────────────────────────────

describe("getRemoteHeadSha", () => {
  it(
    "returns a 40-char hex SHA for a known public repo",
    { timeout: 15_000 },
    () => {
      // Uses a well-known stable public repo as an integration target.
      // If git is unavailable or the network is down this returns null —
      // the test is skipped via the conditional assertion below.
      const sha = getRemoteHeadSha("https://github.com/adriancodes/skillguard");
      if (sha === null) {
        // git unavailable or no network — acceptable in CI without git
        return;
      }
      expect(sha).toMatch(/^[0-9a-f]{40}$/);
    },
  );

  it("returns null for a non-existent repo", { timeout: 15_000 }, () => {
    const sha = getRemoteHeadSha(
      "https://github.com/this-org-does-not-exist-xyz/no-repo-either",
    );
    expect(sha).toBeNull();
  });
});
