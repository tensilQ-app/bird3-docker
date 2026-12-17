# Contributing

Contributions to BIRD 3 OCI images are welcome.

- For packaging bugs or feature requests, open an issue with a clear description and relevant reproduction steps.
- For vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
- Submit focused pull requests against the current default branch. Explain the reason for the change and include tests where appropriate.
- Preserve upstream copyright and license notices. Keep documentation in English.

## Local checks

Run the Python test suites from the repository root:

```sh
python3 scripts/test-release.py
python3 scripts/test-rebuild-state.py
python3 scripts/test-retry-release.py
python3 scripts/test-release-notes.py
python3 scripts/test-security-gate.py
python3 scripts/test-licenses.py
```

Full container validation requires Docker with Buildx, GnuPG, and network access to the official source and package repositories. CI validates native Linux AMD64 and ARM64 images, including functional, licensing and security checks.

See [README.md](README.md) for container usage and [LICENSE](LICENSE) for repository licensing.
