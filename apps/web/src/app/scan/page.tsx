/**
 * /scan?repo=<GitHub URL> — Canonical redirect page.
 *
 * Looks up an existing scan for the given repo URL and redirects
 * to the skill detail page. If not found, redirects to the homepage
 * so the user can trigger a fresh scan.
 *
 * Enables shareable links like:
 *   https://skillguard.dev/scan?repo=https://github.com/owner/repo
 */

import { redirect } from "next/navigation";
import { lookupSkill } from "@/lib/db/queries";

export default async function ScanRedirectPage({
  searchParams,
}: {
  searchParams: Promise<{ repo?: string }>;
}) {
  const { repo } = await searchParams;

  if (!repo) {
    redirect("/");
  }

  const skill = await lookupSkill(decodeURIComponent(repo));

  if (skill) {
    redirect(`/skill/${skill.id}`);
  }

  // Not yet scanned — send to homepage with the URL pre-filled in the query
  // The scan form will pick this up if it reads the ?scan= param.
  redirect(`/?scan=${encodeURIComponent(repo)}`);
}
