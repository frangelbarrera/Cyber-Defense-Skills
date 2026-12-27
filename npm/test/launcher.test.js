const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const cliPath = path.join(__dirname, '..', 'bin', 'cyber-defense-skills-mcp-client.js');
const launcher = require(cliPath);

function run(args, env = {}) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    env: { ...process.env, ...env },
    encoding: 'utf8',
  });
}

test('prints help without requiring Python or the server', () => {
  const result = run(['--help'], { PATH: '' });
  assert.equal(result.status, 0);
  assert.match(result.stdout, /Usage:/);
  assert.match(result.stdout, /shell/);
});

test('prints the package version', () => {
  const result = run(['--version'], { PATH: '' });
  assert.equal(result.status, 0);
  assert.equal(result.stdout.trim(), require('../package.json').version);
});

test('does not find an executable through shell syntax', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'cds-launcher-'));
  const fake = path.join(directory, 'not-a-command');
  fs.writeFileSync(fake, '');
  fs.chmodSync(fake, 0o755);
  assert.equal(launcher.findExecutable('not-a-command', { PATH: directory }), fake);
  assert.equal(launcher.findExecutable('not-a-command;touch-owned-file', { PATH: directory }), null);
  fs.rmSync(directory, { recursive: true, force: true });
});

test('validates the current Python runtime', () => {
  const python = launcher.resolvePython(process.env);
  assert.ok(python, 'Python is expected in the test environment');
  const result = launcher.validatePython(python);
  assert.equal(result.ok, true);
  assert.match(result.version, /^3\.(1\d|[2-9]\d)$/);
});
