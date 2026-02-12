"use client";

import { useState, useEffect, useRef } from "react";
import { useRouter } from "next/navigation";
import { toast } from "sonner";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";

const EXAMPLES = [
  { label: "SkillGuard", url: "https://github.com/adrianliechti/skillguard" },
];

const PROGRESS_STEPS = [
  { after: 0,    label: "Cloning…" },
  { after: 2000, label: "Analyzing…" },
  { after: 5000, label: "Almost done…" },
];

export function ScanForm() {
  const router = useRouter();
  const [url, setUrl] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [progressLabel, setProgressLabel] = useState("Scan");
  const [showTimeoutHint, setShowTimeoutHint] = useState(false);
  const timersRef = useRef<ReturnType<typeof setTimeout>[]>([]);

  function clearTimers() {
    timersRef.current.forEach(clearTimeout);
    timersRef.current = [];
  }

  useEffect(() => () => clearTimers(), []);

  async function handleSubmit() {
    if (!url.trim()) return;

    setIsLoading(true);
    setShowTimeoutHint(false);

    // Schedule progressive label updates
    PROGRESS_STEPS.forEach(({ after, label }) => {
      timersRef.current.push(setTimeout(() => setProgressLabel(label), after));
    });
    timersRef.current.push(
      setTimeout(() => setShowTimeoutHint(true), 10_000)
    );

    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url.trim() }),
      });

      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error ?? `Scan failed (${res.status})`);
      }

      const data = await res.json() as {
        skills: Array<{ skillId: string; skillName: string; grade: string; score: number }>;
        cached?: boolean;
      };

      if (data.skills.length === 1) {
        // Single skill — go straight to its detail page
        router.push(`/skill/${data.skills[0].skillId}`);
      } else {
        // Multi-skill repo — go to registry filtered by owner/repo
        const match = url.trim().match(/github\.com\/([^/]+\/[^/?#\s]+)/);
        const repoPath = match?.[1] ?? "";
        router.push(`/registry?search=${encodeURIComponent(repoPath)}`);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "An error occurred");
    } finally {
      clearTimers();
      setIsLoading(false);
      setProgressLabel("Scan");
      setShowTimeoutHint(false);
    }
  }

  return (
    <div className="mx-auto flex w-full max-w-2xl flex-col gap-3">
      <label htmlFor="scan-url" className="sr-only">
        GitHub repository URL
      </label>
      <div className="flex gap-2">
        <Input
          id="scan-url"
          placeholder="https://github.com/owner/repo"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter") handleSubmit(); }}
          disabled={isLoading}
          className="flex-1"
          aria-live="polite"
          aria-busy={isLoading}
        />
        <Button
          variant="default"
          disabled={isLoading || !url.trim()}
          onClick={handleSubmit}
          aria-label={isLoading ? progressLabel : "Scan"}
        >
          {isLoading ? progressLabel : "Scan"}
        </Button>
      </div>

      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <span>Try:</span>
        {EXAMPLES.map(({ label, url: exampleUrl }) => (
          <button
            key={label}
            type="button"
            onClick={() => setUrl(exampleUrl)}
            className="rounded-full border border-border px-2.5 py-0.5 text-xs transition-colors hover:border-primary/50 hover:text-foreground"
          >
            {label}
          </button>
        ))}
      </div>

      {showTimeoutHint && (
        <p className="text-sm text-muted-foreground" role="status">
          Large repo? This may take a moment. Or{" "}
          <a href="/about#cli" className="underline hover:text-foreground">
            use the CLI
          </a>{" "}
          for faster local scanning.
        </p>
      )}
    </div>
  );
}
