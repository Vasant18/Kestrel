# Compliance reports

`kestrel report --framework NAME` shows, for every control of a framework, what
Kestrel's rules found out about it.

A report speaks only for what the listed rules check on the resources that were
scanned. It is not an audit, and it is no statement by the owner of a framework.

## Frameworks

| Name | Framework | Controls listed | Is the list whole? |
|---|---|---|---|
| `cis-aws-5.0.0` | CIS AWS Foundations Benchmark 5.0.0 | 63 | as far as known |
| `cis-azure-3.0.0` | CIS Microsoft Azure Foundations Benchmark 3.0.0 | 159 | no, marked partial |
| `cis-gcp-4.0.0` | CIS Google Cloud Foundation Benchmark 4.0.0 | 84 | as far as known |
| `cis-kubernetes-1.12.0` | CIS Kubernetes Benchmark 1.12.0 | 131 | as far as known |
| `pci-dss-4.0` | PCI DSS 4.0 | 81 | no, marked partial |
| `soc2` | SOC 2 Trust Services Criteria | 61 | yes |
| `iso-27001-2022` | ISO/IEC 27001:2022 Annex A | 93 | yes |
| `nist-csf-2.0` | NIST Cybersecurity Framework 2.0 | 106 | yes |

The catalogues are in `internal/compliance/frameworks/`. Each holds control ids
and a short description **written for Kestrel**, never the text of the
framework. Read the framework itself for what a control asks.

- **CIS**: the ids are those of the Prowler project's files of these versions.
  They were not compared with the CIS documents. The Azure list has a gap in its
  numbering, so it is marked as not whole. CIS's terms restrict claims of
  conformance with its benchmarks; whether your use needs a CIS membership is a
  question for your lawyers.
- **PCI DSS**: only the requirements about configuring systems, networks,
  identities, encryption, logging and testing are listed. The report says that
  the list is not the whole standard, and its numbers are of the listed ones.
- **SOC 2, ISO 27001, NIST CSF**: the mapping from a rule to a control is
  Kestrel's own judgement, not a published mapping.

## What a control's status means

| Status | Meaning |
|---|---|
| `fail` | a mapped rule failed on a resource that has no exception |
| `unknown` | none failed, and something could not be judged, or a mapped rule was not part of the evaluation |
| `pass` | nothing failed, everything was judged, and there was something to judge |
| `pass (partly checked)` | the same, for a control the rules can only check in part |
| `no_resources` | there was nothing to judge |
| `not_covered` | no rule is mapped to the control |

In JSON and CSV "partly checked" is `partial: true` next to the status.

A control is marked partly checked in two cases: its catalogue says that a
configuration can not show all it asks (every control of PCI DSS, SOC 2, ISO
27001 and NIST CSF, and many of CIS), or some of its rules had nothing to look
at while others passed, such as rules for a cloud that was not scanned.

For example, CIS AWS 5.3 and 5.4 are judged for ports 22 and 3389 only, and 1.15
does not count a statement that allows everything only under a condition.

A failure that an exception accepts does not fail a control. The control then
shows how many resources are accepted.

Only static, posture and path rules count. Rules on audit events and on programs
say what happened and not how things are, so they cover no control, even where
they name one. CIS's monitoring controls therefore show as not covered although
`kestrel watch` can alert on some of the same events.

The built-in attack path rules and the rules for a container that meets several
conditions at once name no controls: that no such path was found does not show
that a control is met.

## Reading a report

The first line says how many controls are covered. Totals by status add up to
the number of controls listed.

An **incomplete** report means a scan or the evaluation missed something. A
`pass` or `no_resources` then speaks only for what could be read: a list that was
denied leaves no resources to fail.

## Output

Text, JSON and CSV. The CSV has one row for each control, and every row says
whether the evaluation and the list are complete. Cells that a spreadsheet would
read as a formula are quoted.
