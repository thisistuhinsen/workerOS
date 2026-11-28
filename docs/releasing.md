# Releasing workerOS

The release workflow builds packages with a read-only token. A separate job gets permission to create a tag and a GitHub Release after the packaged-consumer checks and the Linux, hosted WSL2, and strict-custody workflows have passed for the exact release commit.

## Validate a candidate

1. Update the package versions together and review the public source. Copy the candidate's full commit SHA.
2. On the canonical repository's default `main`, run [GitHub release](https://github.com/thisistuhinsen/workerOS/blob/main/.github/workflows/release.yml) with that SHA, the committed version without `v`, and `publish` unchecked. The workflow records the asset checksums and stores the candidate as a GitHub Actions artifact.
3. Review the exact artifact, install its packages in fresh consumers, and review the workflow and public documentation again. To reproduce locally, use Linux x86-64 with glibc 2.38+, Docker, Python 3.12, Node.js 24.22.3, Temurin 25 and Maven. Install the workflow's Python tools into a dedicated environment and use unused output directories:

   ```sh
   python3.12 -m venv .release-venv
   . .release-venv/bin/activate
   python -m pip install 'build==1.3.0' 'setuptools==80.10.2' 'wheel==0.45.1' \
     'packaging==26.4' 'pyproject_hooks==1.3.3' 'uv==0.13.9' 'conan==2.34.0' 'cmake==4.3.0'
   bash scripts/owned-runtime/produce-owned-bwrap.sh ./reviewed-runtime
   bash scripts/build-release.sh --owned-runtime-dir ./reviewed-runtime ./release-assets
   ```

   The producer verifies the pinned upstream source and Ubuntu packages, builds in a network-disabled container and checks the output against the approved ELF and license hashes. The release build compares two clean builds and checks packaged entry points. Compare wheel hashes using the workflow's setuptools and wheel versions, its default `SOURCE_DATE_EPOCH` and the same build environment. A different ZIP generator can change the hash even when the installed modules match.

The v0.8.0 candidate's manifest covers the plain Python wheel, Linux x86-64 wheel with the owned runtime, Python sdist, npm tarball, Maven JAR and POM, and Conan recipe archive. The Linux wheel includes the upstream Bubblewrap license, the exact libcap notice, and the [source and build provenance](../scripts/owned-runtime/PROVENANCE.md). Go and Cargo consume the same reviewed source tag. The [Git consumer check](https://github.com/thisistuhinsen/workerOS/blob/main/scripts/check-git-consumers.sh) verifies a disposable tag at the exact candidate commit and launches both external consumers with the built wheel. The GitHub release job publishes the exact tested artifact from its build job.

### Verify the install paths

Use the [v0.8.0 install guide](install-0.8.0.md) for the current distribution
names, import paths, package coordinates and platform checks. Its prepared
offline bundle supports a clean install before publication. Use the
[tagged v0.7.0 guide](https://github.com/thisistuhinsen/workerOS/blob/v0.7.0/docs/install.md)
to verify or restore that release.

The offline handoff includes the release checksums, the exact source bundle
and separate Go and Cargo resolution receipts. After an authorized public
release, verify the anonymous downloads and public source tag before
advertising those URLs. Capture the public Go checksum from that tagged
source and compare it independently to the public checksum service.

## Authorize a public release

After candidate review, the maintainer commits only `.github/release-version` with the chosen version and one trailing newline. Push that marker commit on its own. The exact marker commit is the release SHA. The workflow also accepts a manual run with `publish` checked when the exact marked tip and version are supplied.

GitHub must report the canonical default `main` as protected for a publishing run. The marker and all required jobs must agree on the version and current SHA. The tag and release must be unused. A publication request that misses a prerequisite fails before reserving a tag.

The publish job checks the artifact, reserves the tag at the exact commit, and uploads assets to a draft. It downloads every asset and compares it byte for byte before publishing that draft. Interruption may leave the reserved tag or an unpublished draft. Inspect the tag, draft and workflow run before choosing a recovery. The workflow refuses existing tags or releases and avoids rerunning uncertain mutations. A reviewed new version can take a new release through the same checks.
