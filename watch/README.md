# Watch

This project checks, on a schedule, that a set of web addresses answer as expected.
The addresses and expected answers are kept in a repository secret and are never printed.
Each run prints only check numbers with OK, WARN or FAIL and a short reason, and it fails when any check fails.
