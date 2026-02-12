/**
 * GET /api/lookup — Look up a skill by repository URL.
 *
 * Query params:
 *   repo  — GitHub repository URL (required)
 *   skill — Skill name (optional, for repos with multiple skills)
 *
 * Returns the full skill detail with latest scan results, or 404.
 */

import { NextRequest, NextResponse } from "next/server";
import { lookupSkill } from "@/lib/db/queries";

export async function GET(request: NextRequest) {
  const { searchParams } = request.nextUrl;

  const repo = searchParams.get("repo");
  const skill = searchParams.get("skill") ?? undefined;

  if (!repo) {
    return NextResponse.json(
      { error: "Missing required query parameter: repo" },
      { status: 400 },
    );
  }

  try {
    const result = await lookupSkill(repo, skill);

    if (!result) {
      return NextResponse.json(
        { error: "Skill not found" },
        { status: 404 },
      );
    }

    return NextResponse.json(result);
  } catch (err) {
    const message =
      err instanceof Error ? err.message : "An unexpected error occurred";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
