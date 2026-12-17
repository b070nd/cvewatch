# SBOM import

`cvewatch project NAME -import-sbom FILE` proposes the technologies of a project, with versions, from an SBOM you already have. It is a project edit like any other: you see the diff first, and nothing is written without `-save`.

```bash
cvewatch project shop -import-sbom sbom.json            # preview: the diff, the hints, the components skipped
cvewatch project shop -import-sbom sbom.json -save      # write it; the edit is audited
```

The flag can be repeated to read several files. A relative path starts at the monitor's root folder (`-root`).

## Formats

- CycloneDX JSON, specVersion 1.5 or newer. The `metadata.component` (the thing the BOM describes) counts as a component, and so do nested ones.
- SPDX JSON, spdxVersion 2.3 (SPDX-2.3).

The format is detected from the content, not the file name. Anything else, such as XML, CycloneDX 1.4 or SPDX 2.2, is refused with an error that says what is supported.

## What a component becomes

A component is matched to a catalog technology in this order, and the first match wins:

1. Its package URL (`purl`), by the packages a technology lists for detection. This works for composer, npm, golang, pypi and maven.
2. Its CPE (the `cpe` field of CycloneDX, the `cpe23Type` and `cpe22Type` references of SPDX), by the vendor:product names of the technology.
3. Its name, exactly, against the technology names and aliases. This is tried only for components without a supported package URL, so an npm library called `redis` is not taken for Redis.

The version comes from the component, else from its package URL, else from its CPE. A technology gets a `set_tech` edit when the project does not declare it yet or declares another version. A technology the project already declares at that version produces no edit. If two components give the same technology different versions, the first one is used and the other is reported.

The edits go through the same field rules and audit entry as `-set`; the audit note counts them as changes.

## What is skipped

Components that match no technology, have no version, or contradict an earlier component are skipped. The preview lists them in one hint ("the SBOM import skipped N component(s): ..."), the first ten by name. The command shows hints with the diff.

## MCP

`preview_project_change` and `edit_project` take the same edit as a change:

```json
{"project": "shop", "changes": [{"kind": "import_sbom", "path": "sbom.json"}]}
```

The path is read on the machine the monitor runs on. The TUI applies project edits through the same code, but has no screen for this one.
