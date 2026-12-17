# Initial release validation

Date: 2026-12-17  
Environment: Linux execution host, Python 3.12.16, Git 2.56.1.

| Check | Result |
| --- | --- |
| Standard-library unit/integration tests | 39 passed, 0 failed |
| Python syntax compilation | Passed |
| Source-mode demo: ordinary code edit | ALLOW (exit 0) |
| Source-mode demo: protected CI workflow edit | BLOCK (exit 1) |
| Wheel build without network or runtime dependencies | Passed |
| Clean virtual environment installation of built wheel | Passed |
| Installed-wheel CLI version | 0.1.0 |
| Installed-wheel demo | Both expected decisions passed |

Integration tests use local temporary repositories. They test policy errors,
staged and immutable commit inspection, trusted policy tampering, allowlists,
deletions, metadata changes, credential signatures, symlinks and submodules,
size limits, unusual filenames, and index flags.

This is first-release validation, not an independent security audit. The GitHub
Actions test workflow is included but has not been run remotely; the other
Python versions, Android/Termux, macOS, and Windows have not been tested on real
devices. No repository has been published, and no third-party users or adoption
metrics are claimed.
