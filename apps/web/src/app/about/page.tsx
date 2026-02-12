/**
 * About page — Overview of SkillGuard, analyzer listing, grading
 * system, and CLI usage instructions.
 *
 * Server component that reads the analyzer registry and passes
 * serialized data to the AboutContent client component.
 */

import type { Metadata } from "next";
import { getAllAnalyzers } from "@adriancodes/skillguard";
import { AboutContent } from "@/components/about-content";

export const metadata: Metadata = {
  title: "About",
};

export default function AboutPage() {
  const analyzers = getAllAnalyzers().map((a) => ({
    id: a.id,
    name: a.name,
    description: a.description,
  }));

  return <AboutContent analyzers={analyzers} />;
}
