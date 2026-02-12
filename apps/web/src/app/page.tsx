/**
 * Homepage — Hero section with scan form, stats, and recent scans.
 *
 * Each data section is wrapped in Suspense so they stream in
 * independently without blocking the hero.
 */

import { Suspense } from "react";
import { ScanForm } from "@/components/scan-form";
import { StatsSection } from "@/components/stats-section";
import { RecentScansSection } from "@/components/recent-scans-section";

export const dynamic = "force-dynamic";

export default function HomePage() {
  return (
    <div className="relative mx-auto max-w-4xl px-4 py-16">
      {/* Subtle dot grid background behind hero */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute left-0 top-0 -z-10 h-[480px] w-full overflow-hidden"
        style={{
          backgroundImage:
            "radial-gradient(circle, color-mix(in oklch, var(--border) 80%, transparent) 1px, transparent 1px)",
          backgroundSize: "28px 28px",
          WebkitMaskImage:
            "linear-gradient(to bottom, transparent 0%, black 15%, black 65%, transparent 100%)",
          maskImage:
            "linear-gradient(to bottom, transparent 0%, black 15%, black 65%, transparent 100%)",
        }}
      />

      {/* Hero Section */}
      <section className="mb-12 text-center">
        <h1 className="mb-4 text-4xl font-bold tracking-tight sm:text-5xl">
          Scan a Skill for Security Issues
        </h1>
        <p className="mx-auto mb-8 max-w-2xl text-lg text-muted-foreground">
          SkillGuard analyzes AI agent skills for prompt injection, hidden code
          execution, data exfiltration, and supply chain attacks. Paste a GitHub
          URL to get a security grade in seconds.
        </p>
        <div className="flex justify-center">
          <ScanForm />
        </div>
      </section>

      {/* How it Works */}
      <section className="mb-12">
        <h2 className="mb-6 text-center text-lg font-semibold text-muted-foreground">
          How it works
        </h2>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          {[
            {
              step: "1",
              title: "Paste a GitHub URL",
              desc: "Enter any public GitHub repo URL containing a SKILL.md file.",
            },
            {
              step: "2",
              title: "22 Analyzers Run",
              desc: "Prompt injection, data exfiltration, supply chain attacks, and more — checked automatically.",
            },
            {
              step: "3",
              title: "Get a Security Grade",
              desc: "Receive a risk score (0–100) and grade from A (clean) to F (malicious) in seconds.",
            },
          ].map(({ step, title, desc }) => (
            <div
              key={step}
              className="flex flex-col items-center gap-3 rounded-xl border border-border bg-card p-6 text-center"
            >
              <div className="flex h-9 w-9 items-center justify-center rounded-full bg-primary text-lg font-bold text-primary-foreground">
                {step}
              </div>
              <h3 className="font-semibold">{title}</h3>
              <p className="text-sm text-muted-foreground">{desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Dashboard Stats — streams in independently */}
      <section className="mb-12">
        <Suspense fallback={<div className="h-24 animate-pulse rounded-xl bg-muted" />}>
          <StatsSection />
        </Suspense>
      </section>

      {/* Recent Scans — streams in independently */}
      <Suspense fallback={<div className="h-48 animate-pulse rounded-xl bg-muted" />}>
        <RecentScansSection />
      </Suspense>
    </div>
  );
}
