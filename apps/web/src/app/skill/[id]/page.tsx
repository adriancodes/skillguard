/**
 * Skill detail page — Full scan results for a single skill.
 *
 * Server component that fetches data, then delegates rendering
 * to the SkillDetailView server component.
 */

import { cache } from "react";
import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { SkillDetailView } from "@/components/skill-detail-view";
import { getSkillById } from "@/lib/db/queries";

// React cache() deduplicates the DB call when both generateMetadata
// and the page component call getSkillCached with the same ID.
const getSkillCached = cache(getSkillById);

// ─── Dynamic Metadata ──────────────────────────────────

export async function generateMetadata({
  params,
}: {
  params: Promise<{ id: string }>;
}): Promise<Metadata> {
  const { id } = await params;
  const skill = await getSkillCached(id);

  if (!skill) {
    return { title: "Skill Not Found" };
  }

  const gradeDesc = skill.latestScan
    ? `Grade ${skill.latestScan.grade} · Score ${skill.latestScan.score}/100 · ${skill.latestScan.findingCount} ${skill.latestScan.findingCount === 1 ? "finding" : "findings"}`
    : `Security scan report`;

  return {
    title: `${skill.skillName} — Security Report`,
    description: skill.latestScan?.summary ?? gradeDesc,
    openGraph: {
      title: `${skill.skillName} | SkillGuard`,
      description: gradeDesc,
      type: "website",
    },
    twitter: {
      card: "summary",
      title: `${skill.skillName} | SkillGuard`,
      description: gradeDesc,
    },
  };
}

// ─── Page Component ────────────────────────────────────

export default async function SkillDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const skill = await getSkillCached(id);

  if (!skill) {
    notFound();
  }

  return (
    <div className="mx-auto max-w-4xl px-4 py-10">
      <SkillDetailView
        id={skill.id}
        skill={{
          skillName: skill.skillName,
          repoUrl: skill.repoUrl,
          gitSha: skill.gitSha,
          description: skill.description,
        }}
        latestScan={skill.latestScan}
        findings={skill.findings}
        scanHistory={skill.scanHistory}
      />
    </div>
  );
}
