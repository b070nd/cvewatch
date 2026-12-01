# Export

`cvewatch export` writes the findings with the status of every environment, in one of five formats. The MCP tool `export_findings` returns the same text to an agent.

```bash
cvewatch export -format openvex > vex.json
cvewatch export -format sarif -min high -project shop > cvewatch.sarif
```

| Flag | What it keeps |
|---|---|
| `-format F` | `json` (default), `csv`, `md`, `sarif` or `openvex` |
| `-min S` | this severity and above |
| `-vendor V` | the projects of one vendor; `-` means the projects without one |
| `-project P` | one project |
| `-env E` | one environment |
| `-all` | also the versions known to be outside the affected range |
| `-published T` | published in this time, as for `list` |

The output is stable: the same data gives the same bytes.

## OpenVEX

`-format openvex` writes an [OpenVEX](https://openvex.dev) v0.2.0 document, so a customer or a scanner can read which known vulnerabilities do and do not apply to what you run.

There is one statement per vulnerability and product. A product is a project in one environment, written as a generic package URL: `pkg:generic/shop@prod`, or `pkg:generic/acme/shop@prod` when the project has a vendor `acme`. The vulnerability is the CVE id (with its NVD link) or the id the feed gave, and its aliases are listed.

| cvewatch says | OpenVEX status | Also in the statement |
|---|---|---|
| fixed | `fixed` | the note, as `status_notes` |
| not affected, set by a person | `not_affected` | a justification and the note as `impact_statement` |
| the installed version is outside the affected range | `not_affected` | `vulnerable_code_not_present` |
| what matched is no longer installed, or no longer matches | `not_affected` | `component_not_present` |
| ignored | `affected` | an `action_statement` that the risk is accepted, with the note |
| open, the version could not be checked | `under_investigation` | owner, due date and ticket in `status_notes` |
| open | `affected` | an `action_statement` with owner, due date and ticket |

For a person's `not_affected`, the justification is the OpenVEX value named in the note (for example `inline_mitigations_already_exist`, with spaces or underscores). Without one, it is `vulnerable_code_not_in_execute_path`.

Statements are sorted by vulnerability, then product. The document `@id` is `urn:cvewatch:openvex:` and a SHA-256 of the statements and the generation time, so it stays the same for the same data and moment. The `author` and `tooling` are `cvewatch`. Each statement's `timestamp` is the time of the last change of that environment, or the generation time.

The statuses `fixed`, `not_affected` and the ignored `affected` only appear when the closed environments are part of the export. `cvewatch export` always includes them; in MCP, set `include_closed`.

## SARIF

`-format sarif` writes SARIF 2.1.0: each issue is a rule and each project and environment is a result.

- The message gives the title, the project, environment and status, then the priority reasons of the issue (`Priority: ...`) and the reasons this environment matched (`Matched: ...`).
- The location is the project file, `config/projects/<project>.yaml`, at the line of the matching technology. When the technology cannot be found in the file, the line is 1.

The line is found by name in the project file, whether the technology is a list entry (`- name: php`), in a flow list (`{name: php}`) or a key under `when@prod` (`php: "8.2"`).

## MCP: export_findings

A read-only tool.

| Input | Meaning |
|---|---|
| `format` | required: `json`, `csv`, `md`, `sarif` or `openvex` |
| `min_severity`, `vendor`, `project`, `env` | the same filters as `list_findings` |
| `include_unaffected` | also versions known to be outside the affected range |
| `include_closed` | also the fixed, ignored and not-affected environments of issues that are still open somewhere |

It returns the formatted document as text. As in `list_findings`, without `include_closed` only the open environments are exported, so an OpenVEX document from MCP lists only `affected` and `not_affected` statements for open work; set `include_closed` for `fixed` statements and the rest. SARIF locations point at the project file in the same way as in the CLI.
