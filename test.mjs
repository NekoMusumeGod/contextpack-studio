import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  buildTreeString,
  estimateCosts,
  estimateTokens,
  isBinaryContent,
  packFiles,
  redactText,
  shouldIncludePath,
} from './core.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test('redactText catches major cloud, AI, VCS, payment, DB, and PEM secrets deterministically', () => {
  const openaiFake = 'sk-' + 'proj-abcdefghijklmnopqrstuvwxyz123456';
  const anthropicFake = 'sk-' + 'ant-api03-abcdefghijklmnopqrstuvwxyz1234';
  const googleFake = 'AIza' + 'SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGt2x9';
  const stripeFake = 'sk_' + 'live_51AbCdEfGhIjKlMnOpQrStUvWxYz';
  const slackFake = 'xoxb-' + '123456789012-1234567890123-abcdefghijklmnop';
  const ghFake = 'ghp_' + '1234567890abcdefghijklmnopqrstuvwxyzABCD';
  const sample = [
    'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE',
    `OPENAI_API_KEY=${openaiFake}`,
    `ANTHROPIC_API_KEY=${anthropicFake}`,
    `GEMINI=${googleFake}`,
    `GH=${ghFake}`,
    `STRIPE=${stripeFake}`,
    `SLACK=${slackFake}`,
    'DB="postgres://appuser:SuperSecretPass99@db.prod.local:5432/app"',
    'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signaturePart12345',
    '-----BEGIN RSA PRIVATE KEY-----',
    'MIIBOgIBAAJBALeFakeKeyMaterialHere1234567890',
    '-----END RSA PRIVATE KEY-----',
    'REPEAT_AWS=AKIAIOSFODNN7EXAMPLE',
    'SAFE_PLACEHOLDER=your_api_key_here',
  ].join('\n');

  const { text, findings } = redactText(sample, {
    redactSecrets: true,
    redactPii: false,
    filePath: 'src/secrets.env',
  });

  assert.ok(!text.includes('AKIAIOSFODNN7EXAMPLE'));
  assert.ok(!text.includes(openaiFake));
  assert.ok(!text.includes(anthropicFake));
  assert.ok(!text.includes(googleFake));
  assert.ok(!text.includes(ghFake));
  assert.ok(!text.includes(stripeFake));
  assert.ok(!text.includes(slackFake));
  assert.ok(!text.includes('SuperSecretPass99'));
  assert.ok(!text.includes('MIIBOgIBAAJBALeFakeKeyMaterialHere1234567890'));
  assert.ok(text.includes('postgres://appuser:[REDACTED:DB_CONN_URI_1]@db.prod.local:5432/app'));
  assert.ok(text.includes('SAFE_PLACEHOLDER=your_api_key_here'));

  const awsMatches = text.match(/\[REDACTED:AWS_ACCESS_KEY_1\]/g) || [];
  assert.equal(awsMatches.length, 2);
  assert.ok(findings.length >= 10);
});

test('redactText PII mode redacts emails and public IPv4s while preserving 127.0.0.1', () => {
  const sample = 'contact=dev@company.io local=127.0.0.1 remote=198.51.100.42';
  const off = redactText(sample, { redactSecrets: true, redactPii: false });
  assert.equal(off.findings.length, 0);

  const on = redactText(sample, { redactSecrets: true, redactPii: true });
  assert.ok(!on.text.includes('dev@company.io'));
  assert.ok(!on.text.includes('198.51.100.42'));
  assert.ok(on.text.includes('127.0.0.1'));
  assert.equal(on.findings.length, 2);
});

test('packFiles safely escapes CDATA end markers in XML and chooses dynamic fences in Markdown', () => {
  const entries = [
    {
      path: 'docs/guide.md',
      content: 'Use nested fences:\n```js\nconst s = "]]>";\n```\nEnd.',
    },
    {
      path: 'src/app.ts',
      content: 'export const x = 42;\n',
    },
  ];

  const xmlRes = packFiles(entries, { format: 'xml', projectName: 'my-app' });
  assert.ok(xmlRes.output.includes('<repository_context name="my-app"'));
  assert.ok(xmlRes.output.includes(']]]]><![CDATA[>'));

  const mdRes = packFiles(entries, { format: 'md', projectName: 'my-app' });
  assert.ok(mdRes.output.includes('````markdown'));
  assert.ok(mdRes.output.includes('```typescript'));
});

test('estimateTokens, estimateCosts, and shouldIncludePath behave accurately', () => {
  const enTokens = estimateTokens('function helloWorld() { return "hello"; }');
  const zhTokens = estimateTokens('你好世界，这是一段中文代码注释');
  assert.ok(enTokens >= 6);
  assert.ok(zhTokens >= 15);

  const costs = estimateCosts(100_000);
  const sonnet = costs.find((c) => c.id === 'claude-sonnet');
  assert.ok(sonnet);
  assert.equal(sonnet.fits, true);
  assert.ok(Math.abs(sonnet.estimatedUsd - 0.3) < 1e-6);

  assert.equal(shouldIncludePath('node_modules/pkg/index.js'), false);
  assert.equal(shouldIncludePath('assets/logo.png'), false);
  assert.equal(shouldIncludePath('src/index.ts', { includeGlobs: ['src/**'] }), true);
  assert.equal(shouldIncludePath('src/index.test.ts', { includeGlobs: ['src/**'], excludeGlobs: ['**/*.test.ts'] }), false);
  assert.equal(isBinaryContent(Buffer.from([0x41, 0x00, 0x42])), true);
  assert.equal(isBinaryContent(Buffer.from('plain text', 'utf8')), false);

  const tree = buildTreeString(['src/index.ts', 'README.md']);
  assert.ok(tree.includes('src/'));
  assert.ok(tree.includes('README.md'));
});

test('CLI contextpack.mjs handles end-to-end packing, .gitignore, --fail-on-secret, and --out', () => {
  const tmpDir = path.join(__dirname, '.tmp-test-fixture');
  const outFile = path.join(tmpDir, 'out.md');
  fs.rmSync(tmpDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
  fs.mkdirSync(path.join(tmpDir, 'ignored_dir'), { recursive: true });

  try {
    fs.writeFileSync(path.join(tmpDir, '.gitignore'), 'ignored_dir\n*.log\nout.md\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'ignored_dir', 'secret.txt'), 'should not appear', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'debug.log'), 'should not appear', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'src', 'index.js'), 'const key = "AKIAIOSFODNN7EXAMPLE";\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'src', 'binary.dat'), Buffer.from([0x01, 0x02, 0x00, 0x03]));

    const cliPath = path.join(__dirname, 'contextpack.mjs');
    const resFail = spawnSync(
      process.execPath,
      [cliPath, tmpDir, '--format', 'md', '--out', outFile, '--fail-on-secret', '--stats'],
      { encoding: 'utf8' }
    );
    assert.equal(resFail.status, 2);
    assert.ok(resFail.stderr.includes('AWS Access Key ID'));

    const written = fs.readFileSync(outFile, 'utf8');
    assert.ok(written.includes('[REDACTED:AWS_ACCESS_KEY_1]'));
    assert.ok(!written.includes('AKIAIOSFODNN7EXAMPLE'));
    assert.ok(!written.includes('ignored_dir/secret.txt'));
    assert.ok(!written.includes('should not appear'));
    assert.ok(!written.includes('debug.log'));
    assert.ok(!written.includes('binary.dat'));

    fs.writeFileSync(path.join(tmpDir, 'src', 'index.js'), 'export const safe = true;\n', 'utf8');
    const stdoutJson = execFileSync(
      process.execPath,
      [cliPath, tmpDir, '--format', 'json', '--fail-on-secret'],
      { encoding: 'utf8' }
    );
    const parsed = JSON.parse(stdoutJson);
    assert.equal(parsed.stats.totalRedactions, 0);
    assert.equal(parsed.files.length, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('index.html has zero external network links and valid inline JS syntax', () => {
  const htmlPath = path.join(__dirname, 'index.html');
  const html = fs.readFileSync(htmlPath, 'utf8');

  assert.ok(!/https?:\/\//i.test(html), 'Offline studio HTML must not reference external http/https URLs');
  assert.ok(html.includes('wechat-pay.jpg'), 'Must include WeChat Pay QR reference');
  assert.ok(html.includes('0xD28A3fb8aBBc9552E335dc0c70490862448a90F5'), 'Must include Base USDC address');

  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch && scriptMatch[1], 'Inline script block must exist');
  new Function(scriptMatch[1]);
});
