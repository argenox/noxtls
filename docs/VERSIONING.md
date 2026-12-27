# Documentation versioning

The docs site keeps one snapshot per release, so readers can view the documentation for the latest release and for older releases.

## For visitors

Use the version dropdown at the top right of the documentation navbar:

- The newest release is the default and is served at `/docs/`. For this release that is 0.4.0.
- Each older release keeps its own snapshot at `/docs/X.Y.Z/`.
- "Next" at `/docs/next/` is the unreleased working copy in `docs/docs`.

## How it fits together

| Path | Role |
| --- | --- |
| `docs/docs/` | Working copy. Edit pages here. |
| `docs/sidebars.js` | Sidebar for the working copy. |
| `docs/versions.json` | Released versions, newest first. The first entry is the default version. |
| `docs/versioned_docs/version-X.Y.Z/` | Frozen copy of `docs/docs/` taken when X.Y.Z was cut. |
| `docs/versioned_sidebars/version-X.Y.Z-sidebars.json` | Frozen copy of the sidebar for X.Y.Z. |
| `docs/changelog.json` | Source for every release notes page. |

## For maintainers: cutting a new version

Use the library version from `noxtls_version.h`, which is also the release tag without the leading `v`. The steps use `X.Y.Z` for it.

1. Finish the content in `docs/docs/` and run the checks from the repository root:

   ```bash
   python3 scripts/check_docs_style.py
   node scripts/generate-api-docs-from-source.js . /tmp/api-gen/api --check=docs/docs/api
   ```

   The second command lists generated API pages that differ from the committed ones. Regenerate and commit them if the source comments changed. See `docs/docs/api/README.md`.

2. Add an entry for the release at the top of `releases[]` in `docs/changelog.json` with `version`, `date`, `changes`, `fixed` and `known_issues`.

3. Cut the snapshot:

   ```bash
   cd docs
   npm install
   npm run docs:version X.Y.Z
   cd ..
   ```

   This creates `docs/versioned_docs/version-X.Y.Z/` and `docs/versioned_sidebars/version-X.Y.Z-sidebars.json`, and puts `X.Y.Z` at the top of `docs/versions.json`.

4. Generate the release notes. Run this after step 3, because the script takes the latest version from `docs/versions.json`:

   ```bash
   node scripts/generate-release-notes.js .
   ```

   It writes `docs/docs/release-notes.md` for the latest version and `docs/versioned_docs/version-<version>/release-notes.md` for every version that has a changelog entry, so each snapshot shows only its own release notes.

5. Build the site and read the output for broken links and anchors:

   ```bash
   cd docs
   npm run build
   cd ..
   ```

6. Commit and push:

   ```bash
   git add docs/versioned_docs docs/versioned_sidebars docs/versions.json docs/docs/release-notes.md docs/changelog.json
   git commit -m "docs: add version X.Y.Z"
   git push
   ```

After the next deploy the dropdown lists `X.Y.Z` as the default version.

## Fixing a released version

A snapshot is a plain copy. To correct a page in a released version, edit the file under `docs/versioned_docs/version-X.Y.Z/` and, if the page still exists, make the same change in `docs/docs/`. Do not rerun `docs:version` for a version that already exists.
