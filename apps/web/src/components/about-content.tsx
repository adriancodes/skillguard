import Link from "next/link";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { GradeChip } from "./grade-chip";
import { CopyButton } from "./copy-button";

interface AnalyzerInfo {
  id: string;
  name: string;
  description: string;
}

interface AboutContentProps {
  analyzers: AnalyzerInfo[];
}

const gradeRows = [
  { grade: "A", range: "0 – 10", meaning: "Clean" },
  { grade: "B", range: "11 – 25", meaning: "Minor Concerns" },
  { grade: "C", range: "26 – 50", meaning: "Moderate Risk" },
  { grade: "D", range: "51 – 75", meaning: "High Risk" },
  { grade: "F", range: "76 – 100", meaning: "Malicious" },
];

const cliExamples = [
  { label: "Install globally", command: "npm install -g skillguard" },
  { label: "Scan a local skill directory", command: "skillguard scan ./my-skill" },
  {
    label: "Scan and publish results to the registry",
    command: "skillguard scan ./my-skill --publish",
  },
  { label: "Fail CI if score exceeds threshold", command: "skillguard scan ./my-skill --fail-on 30" },
  { label: "JSON output for automation", command: "skillguard scan ./my-skill --format json" },
];

export function AboutContent({ analyzers }: AboutContentProps) {
  return (
    <div className="mx-auto max-w-4xl px-4 py-10">
      {/* Page heading + section nav */}
      <h1 className="mb-4 text-3xl font-bold">About SkillGuard</h1>

      <nav aria-label="Page sections" className="mb-10 flex flex-wrap gap-4 border-b border-border pb-4 text-sm">
        {[
          { href: "#introduction", label: "Introduction" },
          { href: "#analyzers", label: "Analyzers" },
          { href: "#grading", label: "Grading" },
          { href: "#cli", label: "CLI Usage" },
        ].map(({ href, label }) => (
          <a
            key={href}
            href={href}
            className="text-muted-foreground transition-colors hover:text-primary"
          >
            {label}
          </a>
        ))}
      </nav>

      {/* Introduction */}
      <section id="introduction" className="mb-10 scroll-mt-20">
        <p className="mb-3 text-foreground/80">
          SkillGuard is a security scanner purpose-built for AI agent skills.
          As AI assistants gain the ability to install and run third-party
          skills, the attack surface expands dramatically. A malicious skill
          can inject hidden prompts, exfiltrate data, execute arbitrary code,
          or escalate privileges during installation.
        </p>
        <p className="text-foreground/80">
          SkillGuard statically analyzes skill packages to detect these threats
          before they reach your agent. It runs {analyzers.length} specialized
          analyzers covering prompt injection, data exfiltration, supply chain
          attacks, and more. Each skill receives a risk score (0–100) and a
          letter grade from A (clean) to F (malicious).
        </p>
      </section>

      {/* Analyzers */}
      <section id="analyzers" className="mb-10 scroll-mt-20">
        <h2 className="mb-4 text-2xl font-semibold">Analyzers</h2>
        <p className="mb-4 text-sm text-muted-foreground">
          SkillGuard runs {analyzers.length} specialized analyzers against
          every skill. Each analyzer targets a specific attack category.
        </p>
        <Card>
          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <table
                className="w-full table-auto text-sm"
                aria-label="List of security analyzers"
              >
                <thead className="border-b border-border bg-muted/50">
                  <tr>
                    <th className="px-4 py-3 text-left font-semibold text-muted-foreground">
                      Analyzer
                    </th>
                    <th className="px-4 py-3 text-left font-semibold text-muted-foreground">
                      Description
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {analyzers.map((analyzer, i) => (
                    <tr
                      key={analyzer.id}
                      id={analyzer.id}
                      className={i % 2 === 1 ? "bg-muted/30" : ""}
                    >
                      <td className="whitespace-nowrap px-4 py-3 font-medium">
                        <Badge variant="secondary" className="font-mono text-xs">
                          {analyzer.name}
                        </Badge>
                      </td>
                      <td className="px-4 py-3 text-sm text-muted-foreground">
                        {analyzer.description}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      </section>

      {/* Grading System */}
      <section id="grading" className="mb-10 scroll-mt-20">
        <h2 className="mb-4 text-2xl font-semibold">Grading System</h2>
        <p className="mb-4 text-sm text-muted-foreground">
          The risk score is computed from the weighted severity of all
          findings, with a combo multiplier applied when multiple distinct
          attack categories are detected.
        </p>
        <Card>
          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <table
                className="w-full table-auto text-sm"
                aria-label="Grading system"
              >
                <thead className="border-b border-border bg-muted/50">
                  <tr>
                    <th className="px-4 py-3 text-left font-semibold text-muted-foreground">
                      Grade
                    </th>
                    <th className="px-4 py-3 text-left font-semibold text-muted-foreground">
                      Score Range
                    </th>
                    <th className="px-4 py-3 text-left font-semibold text-muted-foreground">
                      Meaning
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {gradeRows.map((row, i) => (
                    <tr
                      key={row.grade}
                      className={i % 2 === 1 ? "bg-muted/30" : ""}
                    >
                      <td className="px-4 py-3">
                        <GradeChip grade={row.grade} size="sm" />
                      </td>
                      <td className="px-4 py-3 font-mono text-sm">
                        {row.range}
                      </td>
                      <td className="px-4 py-3 text-muted-foreground">
                        {row.meaning}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      </section>

      {/* CLI Usage */}
      <section id="cli" className="mb-10 scroll-mt-20">
        <h2 className="mb-4 text-2xl font-semibold">CLI Usage</h2>
        <p className="mb-4 text-sm text-muted-foreground">
          Install the scanner globally or use it via npx. The CLI supports
          scanning local directories, filtering by severity, and publishing
          results to the registry.
        </p>

        <div className="flex flex-col gap-4">
          {cliExamples.map(({ label, command }) => (
            <div key={label}>
              <p className="mb-2 text-sm font-medium text-foreground/80">
                {label}
              </p>
              <div className="flex items-center gap-2 rounded-lg bg-muted px-4 py-3">
                <pre className="flex-1 text-sm">
                  <code>
                    <span className="select-none text-muted-foreground">$ </span>
                    {command}
                  </code>
                </pre>
                <CopyButton text={command} />
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* GitHub link */}
      <section className="text-center">
        <Link
          href="https://github.com/adrianliechti/skillguard"
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1 text-sm text-primary hover:underline"
        >
          View on GitHub
          <svg
            aria-hidden="true"
            className="h-3.5 w-3.5"
            fill="none"
            viewBox="0 0 24 24"
            stroke="currentColor"
            strokeWidth={2}
          >
            <path
              strokeLinecap="round"
              strokeLinejoin="round"
              d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14"
            />
          </svg>
        </Link>
      </section>
    </div>
  );
}
