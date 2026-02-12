/**
 * Registry page — Browse all scanned skills.
 *
 * Server component that reads search, sort, grade, and pagination
 * params from the URL and passes the server-filtered data to the
 * SkillTable client component.
 */

import { Suspense } from "react";
import type { Metadata } from "next";
import { SkillTable } from "@/components/skill-table";
import { listSkills } from "@/lib/db/queries";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Registry",
};

export default async function RegistryPage({
  searchParams,
}: {
  searchParams: Promise<{
    search?: string;
    sort?: string;
    dir?: string;
    page?: string;
    grade?: string;
  }>;
}) {
  const sp = await searchParams;

  const search = sp.search ?? undefined;
  const sort = (sp.sort as
    | "score"
    | "name"
    | "skillName"
    | "recent"
    | "scannedAt"
    | "grade"
    | "findingCount") ?? "scannedAt";
  const dir = (sp.dir as "asc" | "desc") ?? "desc";
  const page = sp.page ? parseInt(sp.page, 10) : 1;
  const grade = sp.grade ?? undefined;

  const { skills, total } = await listSkills({
    search,
    sort,
    dir,
    page,
    perPage: 20,
    grade,
  });

  // Transform SkillWithLatestScan → flat SkillRow for the client table
  const rows = skills.map((s) => ({
    id: s.id,
    skillName: s.skillName,
    repoUrl: s.repoUrl,
    grade: s.latestScan?.grade ?? "—",
    score: s.latestScan?.score ?? 0,
    findingCount: s.latestScan?.findingCount ?? 0,
    scannedAt: s.latestScan?.scannedAt ?? s.createdAt,
  }));

  return (
    <div className="mx-auto max-w-6xl px-4 py-10">
      <h1 className="mb-6 text-3xl font-bold">Skill Registry</h1>
      <Suspense fallback={null}>
        <SkillTable initialSkills={rows} total={total} />
      </Suspense>
    </div>
  );
}
