# Changelog

## [0.0.3]

### Security

- `pulse dashboard --serve` listens on 127.0.0.1 only. It listened on every
  network interface, so other computers could read the page, which can name
  private repositories.

### Fixed

- One Ctrl+C stops `pulse dashboard --serve`, with exit status 0. The first one
  was ignored.
- A port that is taken gives one sentence and exit status 1, not a traceback.
- The README told people to run `pip install pulse`. That installs another
  person's program: pulse is not on PyPI. The README now installs it from this
  repository.
- The README asks for Python 3.11, as the package does. It said 3.9.
- `dashboard/index.html` no longer lists `ai-pay`, `mini-functions`,
  `skeletonic-docs` and `xtasks`, which are archived. Its totals are counted
  again; the other figures are still those of 2026-02-18.

### Changed

- The CI workflow asks only for permission to read the repository.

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
