/**
 * API documentation page.
 *
 * Documents all public SkillGuard API endpoints with curl examples,
 * request/response schemas, rate limits, and a GitHub Actions workflow.
 */

import type { Metadata } from "next";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { CopyButton } from "@/components/copy-button";

export const metadata: Metadata = {
  title: "API Docs",
};

interface CodeBlockProps {
  code: string;
  language?: string;
}

function CodeBlock({ code }: CodeBlockProps) {
  return (
    <div className="flex items-start gap-2 rounded-md bg-zinc-950 px-4 py-3 dark:bg-zinc-900">
      <pre className="flex-1 overflow-x-auto text-xs font-mono leading-relaxed text-zinc-100">
        <code>{code.trim()}</code>
      </pre>
      <CopyButton text={code.trim()} className="mt-0.5 shrink-0 text-zinc-400 hover:text-zinc-100" />
    </div>
  );
}

interface EndpointProps {
  method: "GET" | "POST";
  path: string;
  description: string;
  children: React.ReactNode;
}

function Endpoint({ method, path, description, children }: EndpointProps) {
  return (
    <div className="mb-10">
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <Badge
          variant="outline"
          className={
            method === "GET"
              ? "border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-400"
              : "border-green-500/40 bg-green-500/10 text-green-700 dark:text-green-400"
          }
        >
          {method}
        </Badge>
        <code className="font-mono text-sm font-semibold">{path}</code>
      </div>
      <p className="mb-4 text-sm text-muted-foreground">{description}</p>
      {children}
    </div>
  );
}

export default function ApiDocsPage() {
  return (
    <div className="mx-auto max-w-4xl px-4 py-10">
      <h1 className="mb-2 text-3xl font-bold">API Reference</h1>
      <p className="mb-4 text-muted-foreground">
        All endpoints are available at{" "}
        <code className="rounded bg-muted px-1.5 py-0.5 text-sm font-mono">
          https://skillguard.dev/api
        </code>
        . No authentication required for public endpoints.
      </p>

      {/* Rate limits */}
      <Card className="mb-10">
        <CardContent className="py-4">
          <p className="text-sm">
            <span className="font-medium">Rate limit:</span>{" "}
            <span className="text-muted-foreground">
              10 scan requests per IP per minute. Badge and lookup endpoints are
              not rate limited.
            </span>
          </p>
        </CardContent>
      </Card>

      {/* Section nav */}
      <nav aria-label="API sections" className="mb-10 flex flex-wrap gap-4 border-b border-border pb-4 text-sm">
        {[
          { href: "#scan", label: "POST /api/scan" },
          { href: "#badge", label: "GET /api/badge/:id" },
          { href: "#lookup", label: "GET /api/lookup" },
          { href: "#publish", label: "POST /api/publish" },
          { href: "#github-actions", label: "GitHub Actions" },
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

      {/* ── POST /api/scan ── */}
      <section id="scan" className="mb-12 scroll-mt-20">
        <h2 className="mb-6 text-2xl font-semibold">Scan</h2>

        <Endpoint
          method="POST"
          path="/api/scan"
          description="Clone a public GitHub repository, run all 22 analyzers, store the result, and return a security grade. Scans typically complete in 5–15 seconds."
        >
          <div className="flex flex-col gap-4">
            <div>
              <p className="mb-2 text-xs font-medium text-muted-foreground uppercase tracking-wide">Request</p>
              <CodeBlock code={`curl -X POST https://skillguard.dev/api/scan \\
  -H "Content-Type: application/json" \\
  -d '{"url": "https://github.com/owner/repo"}'`} />
            </div>
            <div>
              <p className="mb-2 text-xs font-medium text-muted-foreground uppercase tracking-wide">Response 200</p>
              <CodeBlock code={`{
  "skillId": "01J8KX9ZV3Y2QMKGDP3R1X4N7S",
  "scanId": "01J8KX9ZV3Y2QMKGDP3R1X4N7T",
  "grade": "A",
  "score": 5
}`} />
            </div>
            <div>
              <p className="mb-2 text-xs font-medium text-muted-foreground uppercase tracking-wide">Response 400 (invalid URL)</p>
              <CodeBlock code={`{
  "error": "Invalid URL. Expected a GitHub repository URL (e.g. https://github.com/owner/repo)"
}`} />
            </div>
            <div>
              <p className="mb-2 text-xs font-medium text-muted-foreground uppercase tracking-wide">Response 429 (rate limited)</p>
              <CodeBlock code={`{
  "error": "Rate limit exceeded. Maximum 10 scans per minute."
}`} />
            </div>

            <Card className="border-border bg-muted/30">
              <CardContent className="py-3 text-sm text-muted-foreground">
                <strong className="text-foreground">Fields:</strong>{" "}
                <code className="font-mono text-xs">url</code> — required, must
                be a public GitHub repository URL (
                <code className="font-mono text-xs">https://github.com/owner/repo</code>
                ). Max 2000 characters.
              </CardContent>
            </Card>
          </div>
        </Endpoint>
      </section>

      {/* ── GET /api/badge/:skillId ── */}
      <section id="badge" className="mb-12 scroll-mt-20">
        <h2 className="mb-6 text-2xl font-semibold">Badge</h2>

        <Endpoint
          method="GET"
          path="/api/badge/:skillId"
          description="Returns a shields.io-style SVG badge showing the skill's current security grade. Suitable for embedding in GitHub READMEs. Cached for 1 hour."
        >
          <div className="flex flex-col gap-4">
            <div>
              <p className="mb-2 text-xs font-medium text-muted-foreground uppercase tracking-wide">Request</p>
              <CodeBlock code={`curl https://skillguard.dev/api/badge/01J8KX9ZV3Y2QMKGDP3R1X4N7S`} />
            </div>
            <div>
              <p className="mb-2 text-xs font-medium text-muted-foreground uppercase tracking-wide">Response — SVG image</p>
              <CodeBlock code={`Content-Type: image/svg+xml
Cache-Control: public, max-age=3600, s-maxage=3600

<svg xmlns="http://www.w3.org/2000/svg" width="108" height="20" ...>
  ...
</svg>`} />
            </div>
            <div>
              <p className="mb-2 text-xs font-medium text-muted-foreground uppercase tracking-wide">Markdown embed</p>
              <CodeBlock code={`[![SkillGuard](https://skillguard.dev/api/badge/SKILL_ID)](https://skillguard.dev/skill/SKILL_ID)`} />
            </div>
            <div>
              <p className="mb-2 text-xs font-medium text-muted-foreground uppercase tracking-wide">HTML embed</p>
              <CodeBlock code={`<a href="https://skillguard.dev/skill/SKILL_ID">
  <img src="https://skillguard.dev/api/badge/SKILL_ID" alt="SkillGuard Security Grade"/>
</a>`} />
            </div>
          </div>
        </Endpoint>
      </section>

      {/* ── GET /api/lookup ── */}
      <section id="lookup" className="mb-12 scroll-mt-20">
        <h2 className="mb-6 text-2xl font-semibold">Lookup</h2>

        <Endpoint
          method="GET"
          path="/api/lookup"
          description="Look up an existing scan by repository URL. Returns the latest scan result without triggering a new scan."
        >
          <div className="flex flex-col gap-4">
            <div>
              <p className="mb-2 text-xs font-medium text-muted-foreground uppercase tracking-wide">Request</p>
              <CodeBlock code={`curl "https://skillguard.dev/api/lookup?url=https://github.com/owner/repo"`} />
            </div>
            <div>
              <p className="mb-2 text-xs font-medium text-muted-foreground uppercase tracking-wide">Response 200</p>
              <CodeBlock code={`{
  "skillId": "01J8KX9ZV3Y2QMKGDP3R1X4N7S",
  "skillName": "my-skill",
  "grade": "A",
  "score": 5,
  "findingCount": 0,
  "scannedAt": "2025-01-15T12:34:56.000Z"
}`} />
            </div>
            <div>
              <p className="mb-2 text-xs font-medium text-muted-foreground uppercase tracking-wide">Response 404 (not yet scanned)</p>
              <CodeBlock code={`{
  "error": "Skill not found. Submit a scan first via POST /api/scan."
}`} />
            </div>
          </div>
        </Endpoint>
      </section>

      {/* ── POST /api/publish ── */}
      <section id="publish" className="mb-12 scroll-mt-20">
        <h2 className="mb-6 text-2xl font-semibold">Publish</h2>

        <Endpoint
          method="POST"
          path="/api/publish"
          description="Publish a local CLI scan result to the registry. Used by the skillguard CLI --publish flag to store results from local scans."
        >
          <div className="flex flex-col gap-4">
            <div>
              <p className="mb-2 text-xs font-medium text-muted-foreground uppercase tracking-wide">CLI usage (recommended)</p>
              <CodeBlock code={`skillguard scan ./my-skill --publish`} />
            </div>
            <div>
              <p className="mb-2 text-xs font-medium text-muted-foreground uppercase tracking-wide">Direct request</p>
              <CodeBlock code={`curl -X POST https://skillguard.dev/api/publish \\
  -H "Content-Type: application/json" \\
  -d "$(skillguard scan ./my-skill --format json)"`} />
            </div>
          </div>
        </Endpoint>
      </section>

      {/* ── GitHub Actions ── */}
      <section id="github-actions" className="mb-12 scroll-mt-20">
        <h2 className="mb-6 text-2xl font-semibold">GitHub Actions</h2>
        <p className="mb-4 text-sm text-muted-foreground">
          Add SkillGuard to your CI pipeline to automatically scan your skill on
          every push and fail the build if the risk score exceeds a threshold.
        </p>

        <Card className="mb-4">
          <CardHeader className="pb-2">
            <p className="text-sm font-medium">.github/workflows/skillguard.yml</p>
          </CardHeader>
          <CardContent className="pt-0">
            <CodeBlock code={`name: SkillGuard Security Scan

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  security-scan:
    name: Scan skill security
    runs-on: ubuntu-latest

    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-node@v4
        with:
          node-version: '20'

      - name: Install SkillGuard scanner
        run: npm install -g skillguard

      - name: Scan skill
        run: skillguard scan . --fail-on 30 --publish
        # --fail-on 30   → fail CI if risk score > 30 (grade C or worse)
        # --publish       → push result to https://skillguard.dev registry`} />
          </CardContent>
        </Card>

        <Card className="border-border bg-muted/30">
          <CardContent className="py-4 text-sm text-muted-foreground">
            <p className="mb-2">
              <strong className="text-foreground">--fail-on &lt;score&gt;</strong>{" "}
              exits with code 1 if the computed risk score exceeds the threshold.
              Recommended thresholds:
            </p>
            <ul className="ml-4 list-disc space-y-1 text-xs">
              <li><code className="font-mono">--fail-on 10</code> — fail on anything below Grade A (strict)</li>
              <li><code className="font-mono">--fail-on 30</code> — fail on Grade C or worse (recommended)</li>
              <li><code className="font-mono">--fail-on 75</code> — fail only on Grade F (permissive)</li>
            </ul>
          </CardContent>
        </Card>
      </section>
    </div>
  );
}
