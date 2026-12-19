# Releasing

`fastmcp-apikey-oauth` publishes to PyPI with GitHub Actions Trusted Publishing (OIDC). The workflow does not use a PyPI API token. A GitHub Release publishes to PyPI. A manual `workflow_dispatch` run can publish to TestPyPI or PyPI.

This repository is not on PyPI until the first successful publish. Do not treat a merged packaging change as a release.

## One-time setup

Complete these steps before the first upload. A pending publisher does not reserve the project name until that upload succeeds.

### GitHub Environments

Create two environments on [cargom98/fastmcp-apikey-oauth](https://github.com/cargom98/fastmcp-apikey-oauth):

1. Open **Settings → Environments → New environment**.
2. Create `pypi`. Add required reviewers so a PyPI upload waits for approval. Restrict deployment branches and tags if you want publishes to come only from release tags.
3. Optionally create `testpypi` for TestPyPI dry runs. Required reviewers are optional on this environment.

The publish jobs already set:

| Job | Environment | URL shown on the deployment |
| --- | --- | --- |
| `publish-pypi` | `pypi` | https://pypi.org/p/fastmcp-apikey-oauth |
| `publish-testpypi` | `testpypi` | https://test.pypi.org/p/fastmcp-apikey-oauth |

The environment name in the workflow must match the name registered with the trusted publisher.

### PyPI pending publisher

The project does not exist on PyPI yet. Register a **pending** publisher:

1. Sign in at [PyPI](https://pypi.org/) and open [Publishing](https://pypi.org/manage/account/publishing/).
2. Add a GitHub Actions pending publisher with these values:

| Field | Value |
| --- | --- |
| PyPI Project Name | `fastmcp-apikey-oauth` |
| Owner | `cargom98` |
| Repository name | `fastmcp-apikey-oauth` |
| Workflow name | `publish.yml` |
| Environment name | `pypi` |

3. Save the publisher. After the first successful upload, PyPI converts it into a normal publisher for the project.

### TestPyPI pending publisher (optional)

TestPyPI uses a separate account from PyPI. To dry-run the same workflow:

1. Sign in at [TestPyPI](https://test.pypi.org/) and open [Publishing](https://test.pypi.org/manage/account/publishing/).
2. Add a GitHub Actions pending publisher with these values:

| Field | Value |
| --- | --- |
| PyPI Project Name | `fastmcp-apikey-oauth` |
| Owner | `cargom98` |
| Repository name | `fastmcp-apikey-oauth` |
| Workflow name | `publish.yml` |
| Environment name | `testpypi` |

Skip this publisher if you will not run the TestPyPI path.

## Publish a release

The package version lives in `pyproject.toml` and `fastmcp_apikey_oauth.__version__`. Both must match the tag.

1. Confirm `main` is green, including the CI `package` job (`python -m build` and `twine check --strict dist/*`).
2. Tag the release commit and push the tag:

```bash
git checkout main
git pull origin main
git tag v0.2.0
git push origin v0.2.0
```

3. On GitHub, open **Releases → Draft a new release**.
4. Choose the existing tag `v0.2.0`.
5. Set the release title to `v0.2.0` and publish the release.

Publishing the GitHub Release starts [`.github/workflows/publish.yml`](../.github/workflows/publish.yml). The `build` job produces the sdist and wheel. The `publish-pypi` job then uploads those artifacts with Trusted Publishing.

If the `pypi` environment has required reviewers, approve the deployment on the workflow run.

## Manual workflow run

Use **Actions → Publish → Run workflow** when you need a dry run or a publish that is not tied to a GitHub Release.

| `target` | Job that runs | Index |
| --- | --- | --- |
| `testpypi` (default) | `publish-testpypi` | https://test.pypi.org/legacy/ |
| `pypi` | `publish-pypi` | https://pypi.org/ |

PyPI and TestPyPI keep separate version histories. A version uploaded to TestPyPI cannot be uploaded to TestPyPI again. The same version can still be published to PyPI.

## After the first PyPI upload

Confirm the project page at https://pypi.org/project/fastmcp-apikey-oauth/. Then update install instructions in the README. Until that page exists, install from a checkout.
