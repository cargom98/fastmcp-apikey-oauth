# Releasing

`fastmcp-apikey-oauth` publishes to PyPI with GitHub Actions Trusted Publishing (OIDC). The workflow does not use a PyPI API token. A GitHub Release publishes to PyPI. A manual `workflow_dispatch` run publishes to TestPyPI only.

The package is on PyPI at https://pypi.org/project/fastmcp-apikey-oauth/. The latest published release is `0.13.0`. A merged packaging change is not a release until that GitHub Release publishes.

Workflow actions are pinned to commit SHAs. Each pin keeps a comment with the version tag that SHA currently matches.

## GitHub Environments

The repository already has a `pypi` environment. Keep required reviewers on that environment so a PyPI upload waits for approval. Restrict deployment branches and tags if publishes should come only from release tags. This document does not change those protection settings.

Optionally keep a `testpypi` environment for TestPyPI dry runs. Required reviewers are optional on this environment.

The publish jobs set:

| Job | Environment | URL shown on the deployment |
| --- | --- | --- |
| `publish-pypi` | `pypi` | https://pypi.org/p/fastmcp-apikey-oauth |
| `publish-testpypi` | `testpypi` | https://test.pypi.org/p/fastmcp-apikey-oauth |

The environment name in the workflow must match the name registered with the trusted publisher.

The `pypi` environment currently has no required reviewers. Until that approval is configured, `workflow_dispatch` cannot publish to PyPI. A published GitHub Release is the only PyPI path.

## Trusted publishers

PyPI and TestPyPI keep separate publishers.

| Field | PyPI | TestPyPI |
| --- | --- | --- |
| Project Name | `fastmcp-apikey-oauth` | `fastmcp-apikey-oauth` |
| Owner | `cargom98` | `cargom98` |
| Repository name | `fastmcp-apikey-oauth` | `fastmcp-apikey-oauth` |
| Workflow name | `publish.yml` | `publish.yml` |
| Environment name | `pypi` | `testpypi` |

Register or confirm those publishers at [PyPI Publishing](https://pypi.org/manage/account/publishing/) and, for dry runs, [TestPyPI Publishing](https://test.pypi.org/manage/account/publishing/).

## Publish a release

The package version lives in `pyproject.toml` and `fastmcp_apikey_oauth.__version__`. Both must match the tag.

1. Confirm `main` is green, including the CI `package` job (`python -m build` and `twine check --strict dist/*`).
2. Tag the release commit and push the tag. Use the version you are releasing, for example `v0.13.0`:

```bash
git checkout main
git pull origin main
git tag v0.13.0
git push origin v0.13.0
```

3. On GitHub, open **Releases → Draft a new release**.
4. Choose the existing tag.
5. Set the release title to that tag and publish the release.

Publishing the GitHub Release starts [`.github/workflows/publish.yml`](../.github/workflows/publish.yml). The `build` job produces the sdist and wheel. The `publish-pypi` job then uploads those artifacts with Trusted Publishing.

If the `pypi` environment has required reviewers, approve the deployment on the workflow run.

## Manual workflow run

Use **Actions → Publish → Run workflow** for a TestPyPI dry run. The only `target` is `testpypi`. That job uploads to https://test.pypi.org/legacy/.

PyPI publishes come from a GitHub Release, not from `workflow_dispatch`.

PyPI and TestPyPI keep separate version histories. A version uploaded to TestPyPI cannot be uploaded to TestPyPI again. The same version can still be published to PyPI.

## After a PyPI upload

Confirm the project page at https://pypi.org/project/fastmcp-apikey-oauth/. Keep the README install instructions on the published version.
