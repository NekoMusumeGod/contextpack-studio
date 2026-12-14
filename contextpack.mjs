#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import {
  DEFAULT_IGNORE_DIRS,
  isBinaryContent,
  packFiles,
  shouldIncludePath,
} from './core.mjs';

function printHelp() {
  console.log(`ContextPack Studio CLI — Zero-dependency LLM context packer & secret redactor

Usage:
  node contextpack.mjs [dir] [options]

Options:
  -f, --format <type>     Output format: xml | md | tree | json (default: xml)
  -o, --out <file>        Write output to file instead of stdout
  -i, --include <glob>    Include glob pattern (repeatable or comma-separated)
  -e, --exclude <glob>    Exclude glob pattern (repeatable or comma-separated)
      --redact            Enable secret redaction (default: on)
      --no-redact         Disable secret redaction
      --redact-pii        Also redact emails and non-loopback IPv4 addresses
      --fail-on-secret    Exit with code 2 if any secret is detected (CI guard)
      --max-file-kb <kb>  Skip files larger than N KB (default: 512)
      --max-tokens <n>    Stop adding files once total tokens exceed N (0 = unlimited)
      --no-gitignore      Do not read root .gitignore patterns
      --stats             Print token, redaction, and model cost stats to stderr
  -h, --help              Show this help message
`);
}

function parseArgs(argv) {
  const opts = {
    dir: '.',
    format: 'xml',
    out: '',
    includeGlobs: [],
    excludeGlobs: [],
    redactSecrets: true,
    redactPii: false,
    failOnSecret: false,
    maxFileKb: 512,
    maxTokens: 0,
    useGitignore: true,
    stats: false,
    help: false,
  };

  let positionalSet = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-f' || arg === '--format') {
      opts.format = (argv[++i] || '').toLowerCase();
    } else if (arg === '-o' || arg === '--out') {
      opts.out = argv[++i] || '';
    } else if (arg === '-i' || arg === '--include') {
      const val = argv[++i] || '';
      opts.includeGlobs.push(...val.split(',').map((s) => s.trim()).filter(Boolean));
    } else if (arg === '-e' || arg === '--exclude') {
      const val = argv[++i] || '';
      opts.excludeGlobs.push(...val.split(',').map((s) => s.trim()).filter(Boolean));
    } else if (arg === '--redact') {
      opts.redactSecrets = true;
    } else if (arg === '--no-redact') {
      opts.redactSecrets = false;
    } else if (arg === '--redact-pii') {
      opts.redactPii = true;
    } else if (arg === '--fail-on-secret') {
      opts.failOnSecret = true;
    } else if (arg === '--max-file-kb') {
      opts.maxFileKb = Number(argv[++i] || 512);
    } else if (arg === '--max-tokens') {
      opts.maxTokens = Number(argv[++i] || 0);
    } else if (arg === '--no-gitignore') {
      opts.useGitignore = false;
    } else if (arg === '--stats') {
      opts.stats = true;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!positionalSet) {
      opts.dir = arg;
      positionalSet = true;
    } else {
      throw new Error(`Unexpected argument: ${arg}`);
    }
  }
  return opts;
}

function loadGitignorePatterns(rootDir) {
  const giPath = path.join(rootDir, '.gitignore');
  if (!fs.existsSync(giPath)) return [];
  const raw = fs.readFileSync(giPath, 'utf8');
  const globs = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('!')) continue;
    const clean = line.replace(/\/+$/, '');
    globs.push(clean);
    if (!clean.includes('*')) {
      globs.push(`${clean}/**`);
    }
  }
  return globs;
}

function collectFiles(rootDir, opts) {
  const entries = [];
  const maxBytes = Math.max(1, opts.maxFileKb) * 1024;
  const excludeGlobs = [
    ...opts.excludeGlobs,
    ...(opts.useGitignore ? loadGitignorePatterns(rootDir) : []),
  ];

  function walk(currentDir) {
    const dirents = fs.readdirSync(currentDir, { withFileTypes: true });
    dirents.sort((a, b) => a.name.localeCompare(b.name));
    for (const d of dirents) {
      if (d.isSymbolicLink()) continue;
      const fullPath = path.join(currentDir, d.name);
      const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');
      if (d.isDirectory()) {
        if (DEFAULT_IGNORE_DIRS.has(d.name)) continue;
        walk(fullPath);
      } else if (d.isFile()) {
        if (
          !shouldIncludePath(relPath, {
            includeGlobs: opts.includeGlobs,
            excludeGlobs,
          })
        ) {
          continue;
        }
        const stat = fs.statSync(fullPath);
        if (stat.size > maxBytes) continue;
        const buf = fs.readFileSync(fullPath);
        if (isBinaryContent(buf)) continue;
        entries.push({
          path: relPath,
          content: buf.toString('utf8'),
        });
      }
    }
  }

  walk(rootDir);
  return entries;
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }

  const rootDir = path.resolve(opts.dir);
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    console.error(`Error: Directory not found: ${rootDir}`);
    process.exit(1);
  }

  const entries = collectFiles(rootDir, opts);
  const result = packFiles(entries, {
    format: opts.format,
    redactSecrets: opts.redactSecrets,
    redactPii: opts.redactPii,
    maxTokens: opts.maxTokens,
    projectName: path.basename(rootDir) || 'project',
  });

  if (opts.out) {
    const outPath = path.resolve(opts.out);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, result.output, 'utf8');
  } else {
    process.stdout.write(result.output + '\n');
  }

  if (opts.stats || (opts.failOnSecret && result.findings.length > 0)) {
    const s = result.stats;
    console.error(
      `[ContextPack] project=${s.projectName} files=${s.fileCount} tokens=${s.totalTokens} redactions=${s.totalRedactions}`
    );
    if (opts.stats) {
      for (const c of s.costs) {
        console.error(
          `  - ${c.name}: ~$${c.estimatedUsd.toFixed(4)} (${c.utilizationPct.toFixed(1)}% of ${(c.contextWindow / 1000).toFixed(0)}k)`
        );
      }
    }
    if (result.findings.length > 0) {
      for (const f of result.findings) {
        console.error(
          `  [SECRET:${f.severity}] ${f.filePath}:${f.line}:${f.column} (${f.label}) -> ${f.placeholder}`
        );
      }
    }
  }

  if (opts.failOnSecret && result.findings.length > 0) {
    process.exit(2);
  }
}

main();
