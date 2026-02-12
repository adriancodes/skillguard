/**
 * Shared utility functions for the web dashboard.
 */

import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

// ─── shadcn/ui standard cn() utility ──────────────────
export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

// ─── ULID Generation ──────────────────────────────────
// Lightweight ULID implementation (no external dependency)

const ENCODING = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function encodeTime(now: number, len: number): string {
  let str = "";
  for (let i = len; i > 0; i--) {
    const mod = now % ENCODING.length;
    str = ENCODING[mod] + str;
    now = (now - mod) / ENCODING.length;
  }
  return str;
}

function encodeRandom(len: number): string {
  let str = "";
  const randomBytes = new Uint8Array(len);
  crypto.getRandomValues(randomBytes);
  for (let i = 0; i < len; i++) {
    str += ENCODING[randomBytes[i] % ENCODING.length];
  }
  return str;
}

export function ulid(): string {
  return encodeTime(Date.now(), 10) + encodeRandom(16);
}

// ─── Color Maps ───────────────────────────────────────
// These return Tailwind className strings for use with shadcn Badge (variant="outline")

/** Map grade letters to Tailwind className strings for Badge */
export const gradeColor: Record<string, string> = {
  A: "border-green-500/40 bg-green-500/10 text-green-700 dark:text-green-400",
  B: "border-green-500/40 bg-green-500/10 text-green-700 dark:text-green-400",
  C: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-400",
  D: "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-400",
  F: "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-400",
};

/** Map severity levels to Tailwind className strings for Badge */
export const severityColor: Record<string, string> = {
  CRITICAL: "border-red-600/40 bg-red-600/10 text-red-800 dark:text-red-400",
  HIGH: "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-400",
  MEDIUM: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-400",
  LOW: "border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-400",
  INFO: "border-border bg-secondary text-secondary-foreground",
};

/** Map grade letters to human-readable descriptions */
export const gradeLabel: Record<string, string> = {
  A: "Clean",
  B: "Minor Concerns",
  C: "Moderate Risk",
  D: "High Risk",
  F: "Malicious",
};

// ─── Formatting ───────────────────────────────────────

/** Format a timestamp string to a human-readable relative time */
export function formatRelativeTime(isoString: string): string {
  const date = new Date(isoString);
  const now = new Date();
  const diffMs = now.getTime() - date.getTime();
  const diffSecs = Math.floor(diffMs / 1000);
  const diffMins = Math.floor(diffSecs / 60);
  const diffHours = Math.floor(diffMins / 60);
  const diffDays = Math.floor(diffHours / 24);

  if (diffSecs < 60) return "just now";
  if (diffMins < 60) return `${diffMins}m ago`;
  if (diffHours < 24) return `${diffHours}h ago`;
  if (diffDays < 30) return `${diffDays}d ago`;
  return date.toLocaleDateString();
}

/** Format scan duration in ms to human-readable string */
export function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

/** Truncate a string to a maximum length with ellipsis */
export function truncate(str: string, maxLen: number): string {
  if (str.length <= maxLen) return str;
  return str.slice(0, maxLen - 1) + "\u2026";
}
