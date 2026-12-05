# Reporting engine — 5.20.0

`ReportExporter` builds one normalized `argus.report.v1` JSON document and reuses it for JSON, HTML and PDF output. It reads the findings repository through the caller, enriches each finding with its workflow state and confidence, then attaches up to 500 evidence records per finding.

## Formats

- JSON: machine-readable source of record, UTF-8, indented.
- HTML: printable executive summary and technical finding sections; all finding-controlled strings are HTML-escaped.
- PDF: A4 output rendered from the same HTML document using Qt Gui's `QPdfWriter` and `QTextDocument`.

Evidence records include type, summary, content, reproduction steps, remediation, capture timestamp, actor, SHA-256 and an integrity verification result. A failed verification is reported; it does not silently rewrite the digest.

## Interpretation and limitations

Severity, engine state, workflow status and analyst confidence are distinct fields. The report explicitly cautions that an automated observation is not necessarily a confirmed vulnerability. Hash verification only checks the stored text against its recorded digest. It does not prove who collected it or whether the source was genuine. No report signing, raw PCAP/HAR import, binary attachment packaging or scan execution occurs during export.

The export dialog reads up to 10,000 most recent persisted findings. The report generator itself has no network access and does not change database records.
