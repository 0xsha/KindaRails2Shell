# Security policy

This repository is an offensive-security research artifact. It intentionally
contains code that demonstrates CVE-2026-66066 against a target selected by the
operator.

Only run it against systems you own or have explicit permission to test.
Exploit commands and `scan --active` upload persistent Active Storage blobs;
passive `scan` does not. `rce` also executes the operator-supplied command and
briefly creates a randomly named file under `/tmp` on the target.

For vulnerabilities in this tool or its Docker lab, use GitHub's private
security-reporting feature for this repository. Do not include live credentials
or third-party target data in a public issue.
