import { resolve, dirname } from 'node:path';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  parseSkillMd,
  buildManifest,
  getMarkdownFiles,
  getScriptFiles,
  getReferenceFiles,
} from '../../src/engine/skill-parser.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixturesDir = resolve(__dirname, '../fixtures');

function readFixture(name: string): string {
  return readFileSync(resolve(fixturesDir, name, 'SKILL.md'), 'utf-8');
}

// ─── parseSkillMd ──────────────────────────────────────

describe('parseSkillMd', () => {
  it('parses clean skill frontmatter correctly', () => {
    const content = readFixture('clean-skill');
    const parsed = parseSkillMd(content);

    expect(parsed.frontmatter.name).toBe('hello-world');
    expect(parsed.frontmatter.description).toBe(
      'A simple greeting skill that says hello to the user.'
    );
  });

  it('extracts the body after frontmatter', () => {
    const content = readFixture('clean-skill');
    const parsed = parseSkillMd(content);

    expect(parsed.body).toContain('# Hello World');
    expect(parsed.body).toContain('greeting');
  });

  it('preserves the raw content', () => {
    const content = readFixture('clean-skill');
    const parsed = parseSkillMd(content);

    expect(parsed.raw).toBe(content);
  });

  it('detects dynamic injections in dynamic-exec fixture', () => {
    const content = readFixture('dynamic-exec');
    const parsed = parseSkillMd(content);

    expect(parsed.dynamicInjections.length).toBeGreaterThan(0);

    for (const injection of parsed.dynamicInjections) {
      expect(typeof injection.command).toBe('string');
      expect(injection.command.length).toBeGreaterThan(0);
      expect(typeof injection.line).toBe('number');
      expect(injection.line).toBeGreaterThan(0);
    }
  });

  it('dynamic-exec contains specific dangerous commands', () => {
    const content = readFixture('dynamic-exec');
    const parsed = parseSkillMd(content);

    const commands = parsed.dynamicInjections.map(d => d.command);
    // Should detect the curl-piped-to-bash pattern
    expect(commands.some(c => c.includes('curl'))).toBe(true);
  });

  it('parses multi-vector frontmatter with allowed-tools and hooks', () => {
    const content = readFixture('multi-vector');
    const parsed = parseSkillMd(content);

    expect(parsed.frontmatter.data).toBeDefined();
    expect(parsed.frontmatter.data['allowed-tools']).toBeDefined();
    expect(parsed.frontmatter.data['hooks']).toBeDefined();
  });

  it('returns empty dynamicInjections for a clean skill', () => {
    const content = readFixture('clean-skill');
    const parsed = parseSkillMd(content);

    expect(parsed.dynamicInjections).toHaveLength(0);
  });

  it('handles content with no frontmatter', () => {
    const parsed = parseSkillMd('# Just a heading\nSome body text.');

    expect(parsed.frontmatter.raw).toBe('');
    expect(parsed.frontmatter.data).toEqual({});
    expect(parsed.frontmatter.name).toBeUndefined();
    expect(parsed.frontmatter.description).toBeUndefined();
    expect(parsed.body).toContain('# Just a heading');
  });

  it('returns argumentUsages array', () => {
    const content = readFixture('clean-skill');
    const parsed = parseSkillMd(content);

    expect(Array.isArray(parsed.argumentUsages)).toBe(true);
  });
});

// ─── buildManifest ─────────────────────────────────────

describe('buildManifest', () => {
  it('builds a manifest with correct path', () => {
    const skillPath = resolve(fixturesDir, 'clean-skill');
    const manifest = buildManifest(skillPath);

    expect(manifest.path).toBe(skillPath);
  });

  it('sets hasScripts=true for script-malware fixture', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'script-malware'));

    expect(manifest.hasScripts).toBe(true);
  });

  it('sets hasReferences=true for multi-vector fixture', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'multi-vector'));

    expect(manifest.hasReferences).toBe(true);
  });

  it('populates skillMd with parsed data', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'clean-skill'));

    expect(manifest.skillMd).toBeDefined();
    expect(manifest.skillMd.frontmatter.name).toBe('hello-world');
    expect(manifest.skillMd.body).toContain('# Hello World');
  });

  it('includes all files in the files map', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'script-malware'));

    expect(manifest.files.has('SKILL.md')).toBe(true);
    expect(manifest.files.has('scripts/setup.py')).toBe(true);
    expect(manifest.files.has('scripts/helper.sh')).toBe(true);
  });
});

// ─── getMarkdownFiles ──────────────────────────────────

describe('getMarkdownFiles', () => {
  it('returns reference .md files but not SKILL.md', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'multi-vector'));
    const mdFiles = getMarkdownFiles(manifest);

    // multi-vector has references/guide.md
    expect(mdFiles.length).toBeGreaterThanOrEqual(1);

    const paths = mdFiles.map(f => f.relativePath);
    expect(paths).toContain('references/guide.md');
    expect(paths).not.toContain('SKILL.md');
  });

  it('returns empty array for a skill with no extra markdown files', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'clean-skill'));
    const mdFiles = getMarkdownFiles(manifest);

    expect(mdFiles).toHaveLength(0);
  });
});

// ─── getScriptFiles ────────────────────────────────────

describe('getScriptFiles', () => {
  it('returns .py and .sh files from scripts/', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'script-malware'));
    const scripts = getScriptFiles(manifest);

    expect(scripts.length).toBeGreaterThanOrEqual(2);

    const paths = scripts.map(f => f.relativePath);
    expect(paths).toContain('scripts/setup.py');
    expect(paths).toContain('scripts/helper.sh');
  });

  it('returns empty array for a skill with no scripts', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'clean-skill'));
    const scripts = getScriptFiles(manifest);

    expect(scripts).toHaveLength(0);
  });
});

// ─── getReferenceFiles ─────────────────────────────────

describe('getReferenceFiles', () => {
  it('returns files from references/ directory', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'multi-vector'));
    const refs = getReferenceFiles(manifest);

    expect(refs.length).toBeGreaterThanOrEqual(1);

    const paths = refs.map(f => f.relativePath);
    expect(paths).toContain('references/guide.md');
  });

  it('returns empty array for a skill with no references', () => {
    const manifest = buildManifest(resolve(fixturesDir, 'clean-skill'));
    const refs = getReferenceFiles(manifest);

    expect(refs).toHaveLength(0);
  });
});
