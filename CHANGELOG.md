# Changelog

## [0.0.2] - 2026-12-31

### Added

- A manual page, `pulse(1)`, which the wheel installs under `share/man/man1`.
  A test compares it with `--help` both ways, and CI checks it with `man`.

### Changed

- The dashboard, the reports and the requests to GitHub take the version from
  `pulse.__version__`. It stood in three more places by hand.
- CI uses sebastienrousseau/pipelines v0.0.8.

## [0.0.1]

First release.
