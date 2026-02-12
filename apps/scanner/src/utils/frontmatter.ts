/**
 * Zero-dependency YAML frontmatter parser for SKILL.md files.
 *
 * Handles the subset of YAML used in skill frontmatter:
 * - Simple key: value pairs
 * - Quoted strings (single and double)
 * - Arrays (inline [a, b] and multi-line - item)
 * - Nested objects (inline {a: b} and indented)
 * - Booleans, numbers, null
 */

import type { ParsedFrontmatter } from '../types.js';

const FRONTMATTER_REGEX = /^---\r?\n([\s\S]*?)\r?\n---/;

export interface FrontmatterResult {
  frontmatter: ParsedFrontmatter;
  body: string;
}

/**
 * Extract and parse YAML frontmatter from a SKILL.md file.
 * Returns the parsed frontmatter and the remaining markdown body.
 */
export function parseFrontmatter(content: string): FrontmatterResult {
  const match = content.match(FRONTMATTER_REGEX);

  if (!match) {
    return {
      frontmatter: { raw: '', data: {} },
      body: content,
    };
  }

  const raw = match[1];
  const body = content.slice(match[0].length).replace(/^\r?\n/, '');
  const data = parseYamlSubset(raw);

  return {
    frontmatter: {
      raw,
      data,
      name: typeof data.name === 'string' ? data.name : undefined,
      description: typeof data.description === 'string' ? data.description : undefined,
    },
    body,
  };
}

/**
 * Parse a subset of YAML sufficient for skill frontmatter.
 * NOT a full YAML parser — handles the common patterns found in skills.
 */
function parseYamlSubset(yaml: string): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  const lines = yaml.split(/\r?\n/);
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Skip empty lines and comments
    if (line.trim() === '' || line.trim().startsWith('#')) {
      i++;
      continue;
    }

    // Match key: value at top level (no indentation)
    const kvMatch = line.match(/^(\w[\w-]*)\s*:\s*(.*)/);
    if (kvMatch) {
      const key = kvMatch[1];
      const rawValue = kvMatch[2].trim();

      if (rawValue === '' || rawValue === '|' || rawValue === '>') {
        // Multi-line value (block scalar) or empty with nested content
        if (rawValue === '|' || rawValue === '>') {
          // Block scalar — collect indented lines
          const blockLines: string[] = [];
          i++;
          while (i < lines.length) {
            const nextLine = lines[i];
            if (nextLine.match(/^\s+/) || nextLine.trim() === '') {
              blockLines.push(nextLine.replace(/^ {2}/, ''));
              i++;
            } else {
              break;
            }
          }
          result[key] = rawValue === '|'
            ? blockLines.join('\n').trimEnd()
            : blockLines.join(' ').trim();
          continue;
        }

        // Check if next lines are indented (nested object or array)
        const nested = collectIndentedBlock(lines, i + 1);
        if (nested.lines.length > 0) {
          if (nested.lines[0].trim().startsWith('-')) {
            result[key] = parseYamlArray(nested.lines);
          } else {
            result[key] = parseYamlSubset(nested.lines.map(l => l.replace(/^ {2}/, '')).join('\n'));
          }
          i = nested.nextIndex;
          continue;
        }
        result[key] = null;
      } else {
        result[key] = parseYamlValue(rawValue);
      }
    }

    i++;
  }

  return result;
}

/**
 * Collect all lines that are more indented than the current level.
 */
function collectIndentedBlock(lines: string[], startIndex: number): { lines: string[]; nextIndex: number } {
  const collected: string[] = [];
  let i = startIndex;

  while (i < lines.length) {
    const line = lines[i];
    if (line.trim() === '' || line.match(/^\s{2,}/)) {
      collected.push(line);
      i++;
    } else {
      break;
    }
  }

  // Remove trailing empty lines
  while (collected.length > 0 && collected[collected.length - 1].trim() === '') {
    collected.pop();
  }

  return { lines: collected, nextIndex: i };
}

/**
 * Parse a YAML array from indented "- item" lines.
 */
function parseYamlArray(lines: string[]): unknown[] {
  const result: unknown[] = [];

  for (const line of lines) {
    const match = line.match(/^\s*-\s+(.*)/);
    if (match) {
      result.push(parseYamlValue(match[1].trim()));
    }
  }

  return result;
}

/**
 * Parse a single YAML value (string, number, boolean, null, inline array/object).
 */
function parseYamlValue(raw: string): unknown {
  // Remove trailing comment
  const value = raw.replace(/\s+#.*$/, '').trim();

  // Null
  if (value === '' || value === 'null' || value === '~') return null;

  // Boolean
  if (value === 'true' || value === 'True' || value === 'TRUE') return true;
  if (value === 'false' || value === 'False' || value === 'FALSE') return false;

  // Quoted string (double)
  if (value.startsWith('"') && value.endsWith('"')) {
    return value.slice(1, -1).replace(/\\"/g, '"').replace(/\\n/g, '\n').replace(/\\\\/g, '\\');
  }

  // Quoted string (single)
  if (value.startsWith("'") && value.endsWith("'")) {
    return value.slice(1, -1).replace(/''/g, "'");
  }

  // Inline array [a, b, c]
  if (value.startsWith('[') && value.endsWith(']')) {
    const inner = value.slice(1, -1).trim();
    if (inner === '') return [];
    return inner.split(',').map(item => parseYamlValue(item.trim()));
  }

  // Inline object {a: b, c: d}
  if (value.startsWith('{') && value.endsWith('}')) {
    const inner = value.slice(1, -1).trim();
    if (inner === '') return {};
    const obj: Record<string, unknown> = {};
    // Simple split on comma — doesn't handle nested structures but sufficient for skill frontmatter
    for (const pair of inner.split(',')) {
      const colonIdx = pair.indexOf(':');
      if (colonIdx !== -1) {
        const k = pair.slice(0, colonIdx).trim();
        const v = pair.slice(colonIdx + 1).trim();
        obj[k] = parseYamlValue(v);
      }
    }
    return obj;
  }

  // Number (integer or float)
  if (/^-?\d+$/.test(value)) return parseInt(value, 10);
  if (/^-?\d+\.\d+$/.test(value)) return parseFloat(value);

  // Plain string (unquoted)
  return value;
}
