import { listSkills } from "@/lib/db/queries";
import { RecentScans } from "@/components/recent-scans";

export async function RecentScansSection() {
  const { skills: recentSkills } = await listSkills({
    sort: "recent",
    dir: "desc",
    page: 1,
    perPage: 5,
  });

  const serializedSkills = recentSkills.map((s) => ({
    id: s.id,
    skillName: s.skillName,
    repoUrl: s.repoUrl,
    latestScan: s.latestScan
      ? {
          grade: s.latestScan.grade,
          findingCount: s.latestScan.findingCount,
          scannedAt: s.latestScan.scannedAt,
        }
      : null,
  }));

  return <RecentScans skills={serializedSkills} />;
}
