# Findings import

`cvewatch import-findings` reads the SARIF 2.1.0 file of a scanner (CodeQL, Semgrep, Trivy, Checkov and others) and records its results as findings of a project. They are first-party findings: they have their own source type `sarif`, and from then on they are ranked, assigned, tracked and alerted like any other finding. The MCP tool `import_findings` does the same for an agent.

```bash
cvewatch import-findings -project shop results.sarif
cvewatch import-findings -project shop -env prod results.sarif
```

| Flag | Meaning |
|---|---|
| `-project P` | the project the findings belong to; it must exist |
| `-env E` | only this environment of the project (default: every environment of the project) |

The file can come before or after the flags. The output is a short summary, for example `shop from CodeQL: added 12, unchanged 3, reopened 0, closed 1`. Files over 32 MiB are refused.

## MCP tool

`import_findings` is listed only when the server runs with `-allow-write`, like `edit_project`. Inputs: `project`, `env` (optional), and either `sarif` (the document as text) or `path` (a file on the machine the server runs on). It returns the counts `added`, `unchanged`, `reopened` and `closed`, the ids behind them (`added_ids`, `reopened_ids`, `closed_ids`) and the tools named in the file.

## What a result becomes

| Finding field | Taken from |
|---|---|
| id | `SARIF-`, the tool name in capitals (letters and digits, other characters as `-`, at most 12) and ten hex digits, such as `SARIF-CODEQL-3D8925EFA5` |
| title | the rule's short description, else the result message |
| severity | the `security-severity` score (result, else rule) in the CVSS bands (9 and up critical, 7 high, 4 medium, below that low), else the level: `error` is high, `warning` (or none given) medium, `note` low, `none` unknown |
| reference | the rule's `helpUri` |
| matched | `uri:line` of the first location |
| reason | `reported by TOOL rule RULE at URI:LINE` |
| published, first seen | the time of the import |
| applies | affected |

The id is a hash of the tool, the rule and the scanner's `partialFingerprints`. A result without fingerprints is identified by its file, line and message instead, so moving code then makes a new finding. The same result in several environments is one record with a finding per environment. Repeated results in one file count once.

## Importing again

A later file of the same tool is compared with what is recorded for the project in the chosen environments:

- A result that is still listed keeps its status, owner, due date and notes. Its title and severity follow the new file.
- A new result is added.
- A result that is no longer listed, and that a person has not closed, is closed as fixed with the automatic reason `absent_from_import`.
- A result that was closed that way and is listed again is reopened.

A finding that a person closed, ignored or marked not affected stays as it is. Other tools, other projects and other environments are not touched. A tool that appears in the file with no results closes all of its earlier findings in scope.

## Cycles and history

Cycles do not retire, re-judge or reinventory imported findings, since no feed or inventory can confirm them; a change to the project's techs or `since` date leaves them alone. They are alerted once per channel like other findings, and pruning keeps them. Each import writes one audit record (action `import`) with the tools and the counts, and rewrites the reports of the findings it changed.
