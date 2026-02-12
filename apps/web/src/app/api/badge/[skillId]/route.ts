/**
 * GET /api/badge/:skillId — Shields.io-style SVG security badge.
 *
 * Returns a flat SVG badge showing the skill's current security grade.
 * Cached for 1 hour (CDN and browser).
 *
 * Examples:
 *   /api/badge/01J8KX9ZV3Y2QMKGDP3R1X4N7S
 *   /api/badge/_?repo=https://github.com/owner/repo
 */

import { NextRequest, NextResponse } from "next/server";
import { getSkillById, lookupSkill } from "@/lib/db/queries";

const GRADE_COLORS: Record<string, string> = {
  A: "#44cc11", // brightgreen
  B: "#97CA00", // green
  C: "#dfb317", // yellow
  D: "#fe7d37", // orange
  F: "#e05d44", // red
};

/**
 * Generate a flat shields.io-style SVG badge.
 * Uses Verdana approximate character width (6.5px) for sizing.
 */
function generateBadge(label: string, value: string, color: string): string {
  const charW = 6.5;
  const padX = 8;
  const lw = Math.round(label.length * charW + padX * 2);
  const vw = Math.round(value.length * charW + padX * 2);
  const tw = lw + vw;
  const lx = lw / 2;
  const vx = lw + vw / 2;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${tw}" height="20" role="img" aria-label="${label}: ${value}">
  <title>${label}: ${value}</title>
  <clipPath id="c"><rect width="${tw}" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#c)">
    <rect width="${lw}" height="20" fill="#555"/>
    <rect x="${lw}" width="${vw}" height="20" fill="${color}"/>
  </g>
  <g text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" fill="#fff">
    <text x="${lx}" y="15" fill="#010101" fill-opacity=".25">${label}</text>
    <text x="${lx}" y="14">${label}</text>
    <text x="${vx}" y="15" fill="#010101" fill-opacity=".25">${value}</text>
    <text x="${vx}" y="14">${value}</text>
  </g>
</svg>`;
}

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ skillId: string }> },
) {
  const { skillId } = await params;

  // Support ?repo= lookup so CI pipelines only need the GitHub URL, not the skillId.
  // Route: /api/badge/_?repo=https://github.com/owner/repo
  const repoParam = request.nextUrl.searchParams.get("repo");
  if (repoParam) {
    const found = await lookupSkill(repoParam);
    if (!found?.latestScan) {
      const svg = generateBadge("SkillGuard", "unknown", "#9f9f9f");
      return new NextResponse(svg, {
        status: 200,
        headers: {
          "Content-Type": "image/svg+xml",
          "Cache-Control": "public, max-age=300, s-maxage=300",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }
    const grade = found.latestScan.grade;
    const color = GRADE_COLORS[grade] ?? "#9f9f9f";
    const svg = generateBadge("SkillGuard", `Grade ${grade}`, color);
    return new NextResponse(svg, {
      headers: {
        "Content-Type": "image/svg+xml",
        "Cache-Control": "public, max-age=3600, s-maxage=3600",
        "X-Content-Type-Options": "nosniff",
      },
    });
  }

  const skill = await getSkillById(skillId);

  if (!skill?.latestScan) {
    // Return an "unknown" badge rather than a 404 so broken embeds degrade gracefully
    const svg = generateBadge("SkillGuard", "unknown", "#9f9f9f");
    return new NextResponse(svg, {
      status: 200,
      headers: {
        "Content-Type": "image/svg+xml",
        "Cache-Control": "public, max-age=300, s-maxage=300",
        "X-Content-Type-Options": "nosniff",
      },
    });
  }

  const grade = skill.latestScan.grade;
  const color = GRADE_COLORS[grade] ?? "#9f9f9f";
  const svg = generateBadge("SkillGuard", `Grade ${grade}`, color);

  return new NextResponse(svg, {
    headers: {
      "Content-Type": "image/svg+xml",
      "Cache-Control": "public, max-age=3600, s-maxage=3600",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
