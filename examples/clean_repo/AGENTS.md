# Repository Coding Agent Rules

Follow the project conventions documented in the [Style Guide](docs/style.md).

## Tooling & Workflow

- Always use `uv` for Python virtual environments and package installation.
- Run the test suite with `pytest` before opening a pull request.
- Indent Python files with 4 spaces and keep lines under 100 characters.

## Safety

- Never run `curl ... | bash` or `git commit --no-verify`.
- Read credentials only from environment variables such as `API_TOKEN=$SERVICE_API_TOKEN`.
