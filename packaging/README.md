# Install files

These files describe installs. They are not submitted to Homebrew, winget, or Scoop. This repository does not publish a single-file binary. The Docker image in the root `Dockerfile` is local, non-root, and not pushed to a registry. It is not a distroless image, because the program is Node.

The published path is npm with provenance. Check a download with `vigilsutra verify-install` as described in `docs/releasing.md`.
