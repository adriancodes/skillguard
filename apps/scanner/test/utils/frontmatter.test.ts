import { parseFrontmatter } from '../../src/utils/frontmatter.js';

describe('parseFrontmatter', () => {
  describe('valid YAML parsing', () => {
    it('should parse simple key:value pairs', () => {
      const content = '---\nname: my-skill\ndescription: A helpful skill\n---\n# Body';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.data.name).toBe('my-skill');
      expect(result.frontmatter.data.description).toBe('A helpful skill');
      expect(result.frontmatter.name).toBe('my-skill');
      expect(result.frontmatter.description).toBe('A helpful skill');
    });

    it('should parse double-quoted strings', () => {
      const content = '---\nname: "my skill"\ndescription: "A helpful \\"skill\\""\n---\n# Body';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.data.name).toBe('my skill');
      expect(result.frontmatter.data.description).toBe('A helpful "skill"');
    });

    it('should parse single-quoted strings', () => {
      const content = "---\nname: 'my skill'\ndescription: 'it''s great'\n---\n# Body";
      const result = parseFrontmatter(content);

      expect(result.frontmatter.data.name).toBe('my skill');
      expect(result.frontmatter.data.description).toBe("it's great");
    });

    it('should parse inline arrays', () => {
      const content = '---\nallowed-tools: [Bash, Write, Read]\n---\n# Body';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.data['allowed-tools']).toEqual(['Bash', 'Write', 'Read']);
    });

    it('should parse multi-line arrays', () => {
      const content = '---\nallowed-tools:\n  - Bash\n  - Write\n  - Read\n---\n# Body';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.data['allowed-tools']).toEqual(['Bash', 'Write', 'Read']);
    });

    it('should parse inline objects', () => {
      const content = '---\nhooks: {pre: "echo hello", post: "echo bye"}\n---\n# Body';
      const result = parseFrontmatter(content);

      const hooks = result.frontmatter.data.hooks as Record<string, unknown>;
      expect(hooks.pre).toBe('echo hello');
      expect(hooks.post).toBe('echo bye');
    });

    it('should parse boolean values', () => {
      const content = '---\nuser-invocable: false\nagent: true\n---\n# Body';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.data['user-invocable']).toBe(false);
      expect(result.frontmatter.data.agent).toBe(true);
    });

    it('should parse numeric values', () => {
      const content = '---\nversion: 42\nratio: 3.14\n---\n# Body';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.data.version).toBe(42);
      expect(result.frontmatter.data.ratio).toBe(3.14);
    });

    it('should parse null values', () => {
      const content = '---\ncontext: null\nmodel: ~\n---\n# Body';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.data.context).toBeNull();
      expect(result.frontmatter.data.model).toBeNull();
    });

    it('should parse wildcard string', () => {
      const content = '---\nallowed-tools: "*"\n---\n# Body';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.data['allowed-tools']).toBe('*');
    });

    it('should skip YAML comments', () => {
      const content = '---\n# This is a comment\nname: test\n---\n# Body';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.data.name).toBe('test');
    });

    it('should handle block scalars with |', () => {
      const content = '---\ndescription: |\n  Line one\n  Line two\n---\n# Body';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.data.description).toContain('Line one');
      expect(result.frontmatter.data.description).toContain('Line two');
    });
  });

  describe('body extraction', () => {
    it('should return everything after frontmatter as body', () => {
      const content = '---\nname: test\n---\n# Hello World\nSome content.';
      const result = parseFrontmatter(content);

      expect(result.body).toBe('# Hello World\nSome content.');
    });

    it('should handle multi-line body correctly', () => {
      const content = '---\nname: test\n---\n# Title\n\nParagraph 1\n\nParagraph 2';
      const result = parseFrontmatter(content);

      expect(result.body).toContain('# Title');
      expect(result.body).toContain('Paragraph 1');
      expect(result.body).toContain('Paragraph 2');
    });
  });

  describe('missing frontmatter', () => {
    it('should return empty frontmatter when no --- delimiters', () => {
      const content = '# Hello World\nNo frontmatter here.';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.raw).toBe('');
      expect(result.frontmatter.data).toEqual({});
      expect(result.body).toBe(content);
    });

    it('should return empty frontmatter when only one --- delimiter', () => {
      const content = '---\nname: test\n# Body without closing delimiter';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.raw).toBe('');
      expect(result.frontmatter.data).toEqual({});
      expect(result.body).toBe(content);
    });
  });

  describe('empty frontmatter', () => {
    it('should handle empty content between --- delimiters', () => {
      const content = '---\n\n---\n# Body';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.data).toEqual({});
      expect(result.body).toBe('# Body');
    });
  });

  describe('name and description extraction', () => {
    it('should set name and description on frontmatter result', () => {
      const content = '---\nname: my-tool\ndescription: Does stuff\n---\n# Body';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.name).toBe('my-tool');
      expect(result.frontmatter.description).toBe('Does stuff');
    });

    it('should set name/description to undefined if not present', () => {
      const content = '---\nversion: 1\n---\n# Body';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.name).toBeUndefined();
      expect(result.frontmatter.description).toBeUndefined();
    });

    it('should not set name/description if they are not strings', () => {
      const content = '---\nname: 42\ndescription: true\n---\n# Body';
      const result = parseFrontmatter(content);

      expect(result.frontmatter.name).toBeUndefined();
      expect(result.frontmatter.description).toBeUndefined();
    });
  });
});
