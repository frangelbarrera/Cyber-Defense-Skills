#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

const VERSION = require('../package.json').version;
const COMMAND = 'cyber-defense-skills-mcp';
const MIN_PYTHON = [3, 10];

function usage() {
  return `Cyber Defense Skills MCP launcher v${VERSION}

Usage:
  cyber-defense-skills-mcp-client [--] [server options]

Starts the installed Python command: ${COMMAND}
The launcher never invokes a shell and does not read or create credentials.

Options:
  -h, --help       Show this help and exit
  -v, --version    Show the launcher version and exit
  --               Pass all following arguments to the MCP server

Requirements:
  Python >= 3.10 and the cyber-defense-skills Python package installed in PATH.
`;
}

function isExecutable(filePath) {
  try {
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function findExecutable(command, env = process.env) {
  const pathValue = env.PATH || '';
  const pathEntries = pathValue.split(path.delimiter).filter(Boolean);
  const extensions = process.platform === 'win32'
    ? (env.PATHEXT || '.EXE;.CMD;.BAT').split(';')
    : [''];

  for (const directory of pathEntries) {
    for (const extension of extensions) {
      const candidate = path.join(directory, command + extension);
      if (isExecutable(candidate)) return candidate;
    }
  }
  return null;
}

function pythonCandidates(env = process.env) {
  const candidates = [];
  if (env.PYTHON) candidates.push(env.PYTHON);
  candidates.push(process.platform === 'win32' ? 'python.exe' : 'python3');
  candidates.push(process.platform === 'win32' ? 'python' : 'python');
  return [...new Set(candidates)];
}

function resolvePython(env = process.env) {
  for (const candidate of pythonCandidates(env)) {
    const executable = path.isAbsolute(candidate) ? candidate : findExecutable(candidate, env);
    if (executable) return executable;
  }
  return null;
}

function validatePython(pythonPath) {
  const probe = spawnSync(pythonPath, [
    '-c',
    'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}"); raise SystemExit(0 if sys.version_info >= (3, 10) else 1)',
  ], { stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8', windowsHide: true });

  if (probe.error) {
    return { ok: false, message: `Unable to run Python at ${pythonPath}: ${probe.error.message}` };
  }
  const version = (probe.stdout || '').trim() || 'unknown';
  if (probe.status !== 0) {
    return { ok: false, message: `Python >= 3.10 is required (found ${version}).` };
  }
  return { ok: true, version };
}

function printError(message) {
  process.stderr.write(`cyber-defense-skills-mcp-client: ${message}\n`);
}

function main(argv = process.argv.slice(2), env = process.env) {
  if (argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(usage());
    return 0;
  }
  if (argv.includes('--version') || argv.includes('-v')) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }

  const pythonPath = resolvePython(env);
  if (!pythonPath) {
    printError('Python >= 3.10 was not found in PATH (set PYTHON to an executable path if needed).');
    return 1;
  }
  const pythonCheck = validatePython(pythonPath);
  if (!pythonCheck.ok) {
    printError(pythonCheck.message);
    return 1;
  }

  const serverPath = findExecutable(COMMAND, env);
  if (!serverPath) {
    printError(`The ${COMMAND} command was not found in PATH. Install the Python package, including its MCP extra, first.`);
    return 1;
  }

  const forwardedArgs = argv[0] === '--' ? argv.slice(1) : argv;
  const child = spawn(serverPath, forwardedArgs, {
    stdio: 'inherit',
    env,
    windowsHide: false,
    shell: false,
  });
  child.on('error', (error) => {
    printError(`Could not start ${COMMAND}: ${error.message}`);
  });
  child.on('exit', (code, signal) => {
    if (signal) process.kill(process.pid, signal);
    else process.exitCode = code === null ? 1 : code;
  });
  return undefined;
}

if (require.main === module) main();

module.exports = {
  COMMAND,
  MIN_PYTHON,
  findExecutable,
  resolvePython,
  validatePython,
  main,
};
