# About the sources

Every rule cites the CWE entry for its weakness, and a primary guide where one directly supports the advice. The table is `src/sources.yaml`.

When the skill was built (December 2026) each page was checked to exist: OWASP Cheat Sheets, GitHub Docs, Docker Docs, MDN and the Linux kernel documentation in their public source repositories, and the rest through web search. CWE names come from a published copy of MITRE's list, plus CWE-1427, which was newer than that copy and was checked on its own page. The pages can move or change, so check again when you update the rules.

Findings from Trivy, OSV-Scanner, Semgrep and ZAP carry the links those tools supply. Those links were not checked one by one.

`psaudit.sh rules` prints every rule with its severity, confidence and CWE number.
