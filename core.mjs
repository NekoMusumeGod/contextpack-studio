/**
 * ContextPack Studio — Core Engine (Zero Dependencies)
 * Local-first codebase packer with deterministic secret/PII redaction,
 * smart filtering, CJK/code-aware token estimation, and LLM-ready formatters.
 */

export const DEFAULT_IGNORE_DIRS = new Set([
  '.git',
  '.svn',
  '.hg',
  'node_modules',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  '.output',
  '.venv',
  'venv',
  'env',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  'target',
  'coverage',
  '.turbo',
  '.cache',
  '.parcel-cache',
  '.idea',
  '.vscode',
]);

export const DEFAULT_IGNORE_FILES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
  'Cargo.lock',
  'poetry.lock',
  'Pipfile.lock',
  '.DS_Store',
  'Thumbs.db',
]);

export const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff', '.avif',
  '.pdf', '.zip', '.tar', '.gz', '.bz2', '.xz', '.7z', '.rar',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.wasm', '.pyc', '.pyo',
  '.class', '.jar', '.war', '.o', '.a', '.lib',
  '.mp3', '.mp4', '.wav', '.ogg', '.webm', '.avi', '.mov', '.flac',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.sqlite', '.sqlite3', '.db',
]);

export const EXTENSION_LANGUAGES = {
  '.js': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.jsx': 'jsx',
  '.ts': 'typescript',
  '.mts': 'typescript',
  '.cts': 'typescript',
  '.tsx': 'tsx',
  '.py': 'python',
  '.rs': 'rust',
  '.go': 'go',
  '.java': 'java',
  '.kt': 'kotlin',
  '.cs': 'csharp',
  '.cpp': 'cpp',
  '.cc': 'cpp',
  '.c': 'c',
  '.h': 'c',
  '.hpp': 'cpp',
  '.rb': 'ruby',
  '.php': 'php',
  '.swift': 'swift',
  '.sh': 'bash',
  '.bash': 'bash',
  '.zsh': 'zsh',
  '.ps1': 'powershell',
  '.sql': 'sql',
  '.html': 'html',
  '.htm': 'html',
  '.css': 'css',
  '.scss': 'scss',
  '.json': 'json',
  '.yaml': 'yaml',
  '.yml': 'yaml',
  '.toml': 'toml',
  '.xml': 'xml',
  '.md': 'markdown',
  '.mdx': 'mdx',
  '.sol': 'solidity',
  '.graphql': 'graphql',
  '.gql': 'graphql',
  '.dockerfile': 'dockerfile',
};

export const MODEL_CATALOG = [
  { id: 'claude-sonnet', name: 'Claude Sonnet', inputPerMillionUsd: 3.0, contextWindow: 200000 },
  { id: 'claude-opus', name: 'Claude Opus', inputPerMillionUsd: 15.0, contextWindow: 200000 },
  { id: 'gpt-4o', name: 'GPT-4o', inputPerMillionUsd: 2.5, contextWindow: 128000 },
  { id: 'gemini-pro', name: 'Gemini Pro', inputPerMillionUsd: 1.25, contextWindow: 1000000 },
  { id: 'gemini-flash', name: 'Gemini Flash', inputPerMillionUsd: 0.15, contextWindow: 1000000 },
  { id: 'deepseek-v3', name: 'DeepSeek V3', inputPerMillionUsd: 0.27, contextWindow: 128000 },
];

/**
 * Secret detection rules ordered from highest specificity to generic.
 * Rules with `preservePrefixGroup: 1` keep group 1 intact and redact only the value.
 */
export const SECRET_RULES = [
  {
    id: 'PEM_PRIVATE_KEY',
    label: 'PEM Private Key',
    severity: 'critical',
    regex: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g,
  },
  {
    id: 'AWS_ACCESS_KEY',
    label: 'AWS Access Key ID',
    severity: 'critical',
    regex: /\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b/g,
  },
  {
    id: 'ANTHROPIC_KEY',
    label: 'Anthropic API Key',
    severity: 'critical',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    id: 'OPENAI_KEY',
    label: 'OpenAI API Key',
    severity: 'critical',
    regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    id: 'GOOGLE_API_KEY',
    label: 'Google / Gemini API Key',
    severity: 'high',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    id: 'GITHUB_TOKEN',
    label: 'GitHub Token',
    severity: 'critical',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  },
  {
    id: 'STRIPE_KEY',
    label: 'Stripe API Key',
    severity: 'critical',
    regex: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,}\b/g,
  },
  {
    id: 'SLACK_TOKEN',
    label: 'Slack Token',
    severity: 'high',
    regex: /\bxox[baprs]-[0-9]{8,}-[0-9A-Za-z-]{10,}\b/g,
  },
  {
    id: 'DB_CONN_URI',
    label: 'Database URI Credentials',
    severity: 'critical',
    regex: /((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^:\s/"'`]+:)([^@\s/"'`]+)(@[^\s"'`]+)/gi,
    maskMiddleGroup: true,
  },
  {
    id: 'JWT_TOKEN',
    label: 'JWT Bearer Token',
    severity: 'medium',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    id: 'BEARER_HEADER',
    label: 'Authorization Bearer Token',
    severity: 'high',
    regex: /(\bAuthorization\s*:\s*Bearer\s+)([A-Za-z0-9._~+/=-]{16,})/gi,
    preservePrefixGroup: 1,
  },
  {
    id: 'ENV_SECRET_ASSIGN',
    label: 'Secret Assignment',
    severity: 'high',
    regex: /(\b(?:AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|STRIPE_SECRET_KEY|DATABASE_PASSWORD|DB_PASSWORD|PRIVATE_KEY|SECRET_KEY|CLIENT_SECRET|AUTH_TOKEN|ACCESS_TOKEN|API_SECRET|JWT_SECRET|SIGNING_SECRET)\b\s*[:=]\s*["']?)([A-Za-z0-9+/=._~-]{12,})(["']?)/g,
    maskMiddleGroup: true,
  },
];

export const PII_RULES = [
  {
    id: 'EMAIL_ADDRESS',
    label: 'Email Address',
    severity: 'low',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    id: 'IPV4_ADDRESS',
    label: 'IPv4 Address',
    severity: 'low',
    regex: /\b(?!127\.0\.0\.1\b|0\.0\.0\.0\b)(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b/g,
  },
];

function computeLineAndCol(text, index) {
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < index; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastNl = i;
    }
  }
  return { line, column: index - lastNl };
}

function maskPreview(raw) {
  if (raw.length <= 8) return '***';
  return `${raw.slice(0, 4)}...${raw.slice(-3)}`;
}

/**
 * Deterministically redact secrets (and optionally PII) from source text.
 * Returns { text, findings }.
 */
export function redactText(text, options = {}) {
  const { redactSecrets = true, redactPii = false, filePath = '' } = options;
  if (!text || (!redactSecrets && !redactPii)) {
    return { text: text || '', findings: [] };
  }

  const activeRules = [
    ...(redactSecrets ? SECRET_RULES : []),
    ...(redactPii ? PII_RULES : []),
  ];

  const rawMatches = [];
  for (const rule of activeRules) {
    const re = new RegExp(rule.regex.source, rule.regex.flags);
    let m;
    while ((m = re.exec(text)) !== null) {
      if (!m[0]) {
        re.lastIndex++;
        continue;
      }
      if (m[0].includes('[REDACTED:')) continue;

      let replaceStart = m.index;
      let replaceEnd = m.index + m[0].length;
      let secretVal = m[0];

      if (rule.preservePrefixGroup && m[1] !== undefined && m[2] !== undefined) {
        replaceStart = m.index + m[1].length;
        replaceEnd = replaceStart + m[2].length;
        secretVal = m[2];
      } else if (rule.maskMiddleGroup && m[1] !== undefined && m[2] !== undefined) {
        replaceStart = m.index + m[1].length;
        replaceEnd = replaceStart + m[2].length;
        secretVal = m[2];
      }

      // Skip obvious placeholder/example tokens like "your_api_key_here" or "xxxxxxxxxxxx"
      if (/^(?:x{4,}|0{4,}|\*{4,}|your[_-]|example[_-]|changeme|placeholder|redacted)/i.test(secretVal)) {
        continue;
      }

      rawMatches.push({
        start: replaceStart,
        end: replaceEnd,
        ruleId: rule.id,
        label: rule.label,
        severity: rule.severity,
        secretVal,
      });
    }
  }

  // Sort by start ascending, then longer match first; drop overlapping spans.
  rawMatches.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const accepted = [];
  let cursor = 0;
  for (const item of rawMatches) {
    if (item.start >= cursor) {
      accepted.push(item);
      cursor = item.end;
    }
  }

  if (accepted.length === 0) {
    return { text, findings: [] };
  }

  const counters = new Map();
  const valueMap = new Map();
  const findings = [];
  let out = '';
  let pos = 0;

  for (const item of accepted) {
    out += text.slice(pos, item.start);
    const cacheKey = `${item.ruleId}::${item.secretVal}`;
    let placeholder = valueMap.get(cacheKey);
    if (!placeholder) {
      const next = (counters.get(item.ruleId) || 0) + 1;
      counters.set(item.ruleId, next);
      placeholder = `[REDACTED:${item.ruleId}_${next}]`;
      valueMap.set(cacheKey, placeholder);
    }
    out += placeholder;
    pos = item.end;

    const { line, column } = computeLineAndCol(text, item.start);
    findings.push({
      filePath,
      ruleId: item.ruleId,
      label: item.label,
      severity: item.severity,
      line,
      column,
      placeholder,
      preview: maskPreview(item.secretVal),
    });
  }
  out += text.slice(pos);

  return { text: out, findings };
}

export function getExtension(filePath) {
  const normalized = filePath.replace(/\\/g, '/');
  const base = normalized.split('/').pop() || '';
  if (base.toLowerCase() === 'dockerfile') return '.dockerfile';
  const dot = base.lastIndexOf('.');
  return dot >= 0 ? base.slice(dot).toLowerCase() : '';
}

export function detectLanguage(filePath) {
  const ext = getExtension(filePath);
  return EXTENSION_LANGUAGES[ext] || '';
}

export function isBinaryExtension(filePath) {
  return BINARY_EXTENSIONS.has(getExtension(filePath));
}

export function isBinaryContent(bytesOrString) {
  if (typeof bytesOrString === 'string') {
    const sample = bytesOrString.slice(0, 8192);
    return sample.includes('\u0000');
  }
  const len = Math.min(bytesOrString.length, 8192);
  for (let i = 0; i < len; i++) {
    if (bytesOrString[i] === 0) return true;
  }
  return false;
}

export function globToRegExp(glob) {
  let g = glob.trim().replace(/\\/g, '/');
  if (!g) return /^$/;
  if (!g.includes('/')) {
    g = `**/${g}`;
  } else if (g.startsWith('/')) {
    g = g.slice(1);
  }
  let re = '^';
  let i = 0;
  while (i < g.length) {
    if (g[i] === '*' && g[i + 1] === '*') {
      if (g[i + 2] === '/') {
        re += '(?:.+/)?';
        i += 3;
      } else {
        re += '.*';
        i += 2;
      }
    } else if (g[i] === '*') {
      re += '[^/]*';
      i += 1;
    } else if (g[i] === '?') {
      re += '[^/]';
      i += 1;
    } else {
      re += g[i].replace(/[.+^${}()|[\]\\]/g, '\\$&');
      i += 1;
    }
  }
  re += '$';
  return new RegExp(re, 'i');
}

export function shouldIncludePath(relPath, options = {}) {
  const norm = relPath.replace(/\\/g, '/').replace(/^\/+/, '');
  const parts = norm.split('/');
  const baseName = parts[parts.length - 1];

  const {
    ignoreDefaultDirs = true,
    ignoreDefaultFiles = true,
    includeGlobs = [],
    excludeGlobs = [],
  } = options;

  if (ignoreDefaultDirs) {
    for (let i = 0; i < parts.length - 1; i++) {
      if (DEFAULT_IGNORE_DIRS.has(parts[i])) return false;
    }
  }
  if (ignoreDefaultFiles && DEFAULT_IGNORE_FILES.has(baseName)) {
    return false;
  }
  if (isBinaryExtension(norm)) {
    return false;
  }
  for (const ex of excludeGlobs) {
    if (ex && globToRegExp(ex).test(norm)) return false;
  }
  if (includeGlobs.length > 0) {
    const active = includeGlobs.filter(Boolean);
    if (active.length > 0 && !active.some((inc) => globToRegExp(inc).test(norm))) {
      return false;
    }
  }
  return true;
}

/**
 * CJK and code-punctuation-aware token estimator.
 * Closer to BPE token counts than naive chars/4.
 */
export function estimateTokens(text) {
  if (!text) return 0;
  let tokens = 0;
  // Match CJK ideographs individually (~1.3 tokens avg), word runs (~ceil(len/4)), or punctuation/operators
  const re = /[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]|[A-Za-z0-9_]+|[^\sA-Za-z0-9_\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]+|\n/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const tok = m[0];
    if (tok === '\n') {
      tokens += 0.5;
    } else if (tok.charCodeAt(0) >= 0x3000) {
      tokens += 1.3;
    } else if (/^[A-Za-z0-9_]+$/.test(tok)) {
      tokens += Math.max(1, Math.ceil(tok.length / 4));
    } else {
      tokens += Math.max(1, Math.ceil(tok.length / 2));
    }
  }
  return Math.ceil(tokens);
}

export function estimateCosts(totalTokens, catalog = MODEL_CATALOG) {
  return catalog.map((m) => ({
    ...m,
    estimatedUsd: (totalTokens / 1_000_000) * m.inputPerMillionUsd,
    utilizationPct: Math.min(999.9, (totalTokens / m.contextWindow) * 100),
    fits: totalTokens <= m.contextWindow,
  }));
}

export function buildTreeString(paths) {
  const root = {};
  for (const p of [...paths].sort()) {
    const parts = p.replace(/\\/g, '/').split('/').filter(Boolean);
    let node = root;
    for (const part of parts) {
      if (!node[part]) node[part] = {};
      node = node[part];
    }
  }
  const lines = [];
  function walk(node, prefix) {
    const keys = Object.keys(node).sort((a, b) => {
      const aDir = Object.keys(node[a]).length > 0;
      const bDir = Object.keys(node[b]).length > 0;
      if (aDir !== bDir) return aDir ? -1 : 1;
      return a.localeCompare(b);
    });
    keys.forEach((key, idx) => {
      const isLast = idx === keys.length - 1;
      const hasChildren = Object.keys(node[key]).length > 0;
      lines.push(`${prefix}${isLast ? '└── ' : '├── '}${key}${hasChildren ? '/' : ''}`);
      if (hasChildren) {
        walk(node[key], `${prefix}${isLast ? '    ' : '│   '}`);
      }
    });
  }
  walk(root, '');
  return lines.join('\n');
}

function escapeXmlAttr(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function wrapCdata(content) {
  return `<![CDATA[\n${String(content).replace(/\]\]>/g, ']]]]><![CDATA[>')}\n]]>`;
}

function chooseBacktickFence(content) {
  let maxRun = 2;
  const matches = String(content).match(/`+/g);
  if (matches) {
    for (const m of matches) {
      if (m.length > maxRun) maxRun = m.length;
    }
  }
  return '`'.repeat(maxRun + 1);
}

/**
 * Pack prepared file entries into XML, Markdown, Tree, or JSON output.
 * Each input entry: { path: string, content: string }
 */
export function packFiles(entries, options = {}) {
  const {
    format = 'xml',
    redactSecrets = true,
    redactPii = false,
    maxTokens = 0,
    projectName = 'project',
  } = options;

  const processed = [];
  const allFindings = [];
  let totalTokens = 0;
  let skippedByBudget = 0;

  const sorted = [...entries].sort((a, b) => a.path.localeCompare(b.path));
  for (const entry of sorted) {
    const normPath = entry.path.replace(/\\/g, '/').replace(/^\/+/, '');
    const { text: cleanText, findings } = redactText(entry.content, {
      redactSecrets,
      redactPii,
      filePath: normPath,
    });
    const tokens = estimateTokens(cleanText);
    if (maxTokens > 0 && totalTokens + tokens > maxTokens) {
      skippedByBudget++;
      continue;
    }
    totalTokens += tokens;
    allFindings.push(...findings);
    processed.push({
      path: normPath,
      language: detectLanguage(normPath),
      tokens,
      lines: cleanText ? cleanText.split(/\r?\n/).length : 0,
      bytes: cleanText.length,
      redactions: findings.length,
      content: cleanText,
    });
  }

  const tree = buildTreeString(processed.map((f) => f.path));
  const stats = {
    projectName,
    fileCount: processed.length,
    skippedByBudget,
    totalTokens,
    totalRedactions: allFindings.length,
    costs: estimateCosts(totalTokens),
  };

  let output = '';
  if (format === 'xml') {
    const parts = [
      `<repository_context name="${escapeXmlAttr(projectName)}" files="${stats.fileCount}" estimated_tokens="${stats.totalTokens}" redactions="${stats.totalRedactions}">`,
      `  <directory_tree>`,
      tree ? tree.split('\n').map((l) => `    ${escapeXmlAttr(l)}`).join('\n') : '    (empty)',
      `  </directory_tree>`,
      `  <files>`,
    ];
    for (const f of processed) {
      parts.push(
        `    <file path="${escapeXmlAttr(f.path)}" language="${escapeXmlAttr(f.language || 'text')}" tokens="${f.tokens}" redactions="${f.redactions}">`,
        wrapCdata(f.content),
        `    </file>`
      );
    }
    parts.push(`  </files>`, `</repository_context>`);
    output = parts.join('\n');
  } else if (format === 'md' || format === 'markdown') {
    const parts = [
      `# Repository Context: ${projectName}`,
      ``,
      `- **Files:** ${stats.fileCount}${skippedByBudget ? ` (${skippedByBudget} skipped by token budget)` : ''}`,
      `- **Estimated Tokens:** ${stats.totalTokens.toLocaleString()}`,
      `- **Secrets Redacted:** ${stats.totalRedactions}`,
      ``,
      `## Directory Tree`,
      ``,
      '```text',
      tree || '(empty)',
      '```',
      ``,
      `## Files`,
      ``,
    ];
    for (const f of processed) {
      const fence = chooseBacktickFence(f.content);
      parts.push(
        `### \`${f.path}\` (${f.tokens} tokens${f.redactions ? `, ${f.redactions} redacted` : ''})`,
        ``,
        `${fence}${f.language}`,
        f.content,
        fence,
        ``
      );
    }
    output = parts.join('\n');
  } else if (format === 'tree') {
    const tableLines = processed.map((f) => `${f.path} — ${f.tokens} tokens (${f.lines} lines${f.redactions ? `, ${f.redactions} redacted` : ''})`);
    output = [
      `Project: ${projectName}`,
      `Files: ${stats.fileCount} | Estimated Tokens: ${stats.totalTokens} | Redactions: ${stats.totalRedactions}`,
      ``,
      tree || '(empty)',
      ``,
      ...tableLines,
    ].join('\n');
  } else if (format === 'json') {
    output = JSON.stringify(
      {
        stats,
        tree,
        findings: allFindings,
        files: processed,
      },
      null,
      2
    );
  } else {
    throw new Error(`Unsupported format: ${format}`);
  }

  return {
    output,
    stats,
    tree,
    files: processed,
    findings: allFindings,
  };
}
