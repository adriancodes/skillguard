"use client";

import { useState, useCallback, useEffect, type KeyboardEvent } from "react";
import { useRouter, useSearchParams, usePathname } from "next/navigation";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { GradeChip } from "./grade-chip";
import { formatRelativeTime, truncate } from "@/lib/utils";

interface SkillRow {
  id: string;
  skillName: string;
  repoUrl: string;
  grade: string;
  score: number;
  findingCount: number;
  scannedAt: string;
}

interface SkillTableProps {
  initialSkills: SkillRow[];
  total: number;
}

const GRADES = ["A", "B", "C", "D", "F"] as const;
const PAGE_SIZE = 20;

export function SkillTable({ initialSkills, total }: SkillTableProps) {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();

  // Local input state for responsive typing; syncs to URL after debounce
  const [searchInput, setSearchInput] = useState(
    searchParams.get("search") ?? "",
  );

  // Read current state from URL
  const currentSort = searchParams.get("sort") ?? "scannedAt";
  const currentDir = searchParams.get("dir") ?? "desc";
  const currentPage = parseInt(searchParams.get("page") ?? "1", 10);
  const currentGrade = searchParams.get("grade") ?? "";

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  /** Push updated params to the URL — server re-renders with fresh data */
  function pushParams(updates: Record<string, string | null>) {
    const params = new URLSearchParams(searchParams.toString());
    for (const [key, value] of Object.entries(updates)) {
      if (value === null || value === "") {
        params.delete(key);
      } else {
        params.set(key, value);
      }
    }
    router.replace(`${pathname}?${params.toString()}`);
  }

  // Debounce search input → URL update (350ms)
  useEffect(() => {
    const current = searchParams.get("search") ?? "";
    if (searchInput === current) return;
    const timer = setTimeout(() => {
      pushParams({ search: searchInput || null, page: null });
    }, 350);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchInput]);

  function handleSort(key: string) {
    if (currentSort === key) {
      pushParams({
        sort: key,
        dir: currentDir === "asc" ? "desc" : "asc",
        page: null,
      });
    } else {
      pushParams({ sort: key, dir: "asc", page: null });
    }
  }

  function handleGrade(grade: string) {
    pushParams({ grade: grade || null, page: null });
  }

  function ariaSortFor(key: string): "ascending" | "descending" | "none" {
    if (currentSort !== key) return "none";
    return currentDir === "asc" ? "ascending" : "descending";
  }

  const handleKeyActivate = useCallback(
    (callback: () => void) => (e: KeyboardEvent) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        callback();
      }
    },
    [],
  );

  function extractRepo(url: string): string {
    try {
      const u = new URL(url);
      return truncate(u.pathname.replace(/^\//, ""), 40);
    } catch {
      return truncate(url, 40);
    }
  }

  function sortIndicator(key: string) {
    if (currentSort !== key) return null;
    return currentDir === "asc" ? " ↑" : " ↓";
  }

  return (
    <div className="flex flex-col gap-4">
      {/* Search + Grade filter row */}
      <div className="flex flex-wrap items-center gap-3">
        <label htmlFor="registry-search" className="sr-only">
          Search skills
        </label>
        <Input
          id="registry-search"
          placeholder="Search skills..."
          value={searchInput}
          onChange={(e) => {
            setSearchInput(e.target.value);
          }}
          className="max-w-sm"
        />
        <div className="flex flex-wrap gap-1">
          <Button
            size="sm"
            variant={currentGrade === "" ? "default" : "outline"}
            onClick={() => handleGrade("")}
          >
            All
          </Button>
          {GRADES.map((g) => (
            <Button
              key={g}
              size="sm"
              variant={currentGrade === g ? "default" : "outline"}
              onClick={() => handleGrade(g)}
            >
              {g}
            </Button>
          ))}
        </div>
      </div>

      {initialSkills.length === 0 ? (
        <div className="rounded-lg border border-border py-16 text-center text-muted-foreground">
          <p className="text-base font-medium">No skills match your filters.</p>
          <p className="mt-1 text-sm">
            Try adjusting your search or grade filter, or{" "}
            <a href="/" className="text-primary hover:underline">
              scan a new skill
            </a>
            .
          </p>
        </div>
      ) : (
        <>
          <div className="overflow-x-auto rounded-lg border border-border">
            <table
              className="w-full table-auto text-sm"
              aria-label="Skills table"
            >
              <thead className="border-b border-border bg-muted/50">
                <tr>
                  <th
                    role="columnheader"
                    aria-sort={ariaSortFor("skillName")}
                    tabIndex={0}
                    className="cursor-pointer px-4 py-3 text-left font-semibold text-muted-foreground hover:text-foreground"
                    onClick={() => handleSort("skillName")}
                    onKeyDown={handleKeyActivate(() => handleSort("skillName"))}
                  >
                    Skill Name{sortIndicator("skillName")}
                  </th>
                  <th className="px-4 py-3 text-left font-semibold text-muted-foreground">
                    Repository
                  </th>
                  <th
                    role="columnheader"
                    aria-sort={ariaSortFor("grade")}
                    tabIndex={0}
                    className="cursor-pointer px-4 py-3 text-left font-semibold text-muted-foreground hover:text-foreground"
                    onClick={() => handleSort("grade")}
                    onKeyDown={handleKeyActivate(() => handleSort("grade"))}
                  >
                    Grade{sortIndicator("grade")}
                  </th>
                  <th
                    role="columnheader"
                    aria-sort={ariaSortFor("score")}
                    tabIndex={0}
                    className="cursor-pointer px-4 py-3 text-left font-semibold text-muted-foreground hover:text-foreground"
                    onClick={() => handleSort("score")}
                    onKeyDown={handleKeyActivate(() => handleSort("score"))}
                  >
                    Score{sortIndicator("score")}
                  </th>
                  <th
                    role="columnheader"
                    aria-sort={ariaSortFor("findingCount")}
                    tabIndex={0}
                    className="cursor-pointer px-4 py-3 text-left font-semibold text-muted-foreground hover:text-foreground"
                    onClick={() => handleSort("findingCount")}
                    onKeyDown={handleKeyActivate(() =>
                      handleSort("findingCount"),
                    )}
                  >
                    Findings{sortIndicator("findingCount")}
                  </th>
                  <th
                    role="columnheader"
                    aria-sort={ariaSortFor("scannedAt")}
                    tabIndex={0}
                    className="cursor-pointer px-4 py-3 text-left font-semibold text-muted-foreground hover:text-foreground"
                    onClick={() => handleSort("scannedAt")}
                    onKeyDown={handleKeyActivate(() => handleSort("scannedAt"))}
                  >
                    Scanned{sortIndicator("scannedAt")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {initialSkills.map((skill) => (
                  <tr
                    key={skill.id}
                    tabIndex={0}
                    role="link"
                    aria-label={`View scan report for ${skill.skillName}`}
                    className="cursor-pointer hover:bg-muted/50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary"
                    onClick={() => router.push(`/skill/${skill.id}`)}
                    onKeyDown={handleKeyActivate(() =>
                      router.push(`/skill/${skill.id}`),
                    )}
                  >
                    <td className="px-4 py-3">
                      <span className="font-medium">{skill.skillName}</span>
                    </td>
                    <td className="px-4 py-3">
                      <span className="text-sm text-muted-foreground">
                        {extractRepo(skill.repoUrl)}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <GradeChip grade={skill.grade} size="sm" />
                    </td>
                    <td className="px-4 py-3">{skill.score}/100</td>
                    <td className="px-4 py-3">{skill.findingCount}</td>
                    <td className="px-4 py-3">
                      <span className="text-sm text-muted-foreground">
                        {formatRelativeTime(skill.scannedAt)}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between">
            <span className="text-sm text-muted-foreground">
              Showing {initialSkills.length} of {total} skills
            </span>
            <div className="flex gap-2">
              <Button
                size="sm"
                variant="secondary"
                disabled={currentPage <= 1}
                onClick={() =>
                  pushParams({ page: String(currentPage - 1) })
                }
              >
                Previous
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={currentPage >= totalPages}
                onClick={() =>
                  pushParams({ page: String(currentPage + 1) })
                }
              >
                Next
              </Button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
