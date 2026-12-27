# cyber-defense-skills-launcher

A small, honest Node.js launcher for the [Cyber Defense Skills](https://github.com/frangelbarrera/Cyber-Defense-Skills) Python MCP server.

This package is **not the MCP server itself**. It delegates to the `cyber-defense-skills-mcp` console command supplied by the Python installation already available in the user's environment.

## Requirements

- Node.js 18 or newer.
- Python 3.10 or newer available as `python3`/`python` in `PATH` (or via the `PYTHON` environment variable).
- The Cyber Defense Skills Python package installed with its MCP dependencies, so that `cyber-defense-skills-mcp` is available in `PATH`.

The launcher does not install Python, the Python package, or dependencies for you.

## Install and use

```sh
npm install -g cyber-defense-skills-launcher
cyber-defense-skills-mcp-client --workspace .
# Alias:
cds-mcp --workspace .
```

The launcher also supports `--help` and `--version`. Server arguments are passed after `--` when unambiguous forwarding is preferred:

```sh
cds-mcp -- --workspace ./my-workspace
```

## Safety and scope

The launcher validates that Python is at least 3.10, locates the fixed `cyber-defense-skills-mcp` executable in `PATH`, and starts it directly with Node's `spawn` using `shell: false`. It does not accept an arbitrary command, invoke a shell, read credential files, create credentials, or perform authentication. Environment variables are inherited only so the installed Python command behaves normally; do not put secrets in command-line arguments or environment variables.

## Development

```sh
npm install
npm test
npm run pack:check
```

This package is prepared and structured for `npm publish`, but it has **not** been published by this repository change. Publishing still requires the package owner's npm account and an explicit `npm publish` action.

## License

MIT, consistent with the upstream project.
