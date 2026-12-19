# Security Policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub Private Vulnerability Reporting:

<https://github.com/Ideolect/Securenetes/security/advisories/new>

Do not open a public issue or pull request with vulnerability details. Include what you found, the affected
version or commit, the impact, and how to reproduce it (a Securenetes mirror or test setup is enough — see the
rules below).

## Rules of engagement (safe harbour)

We welcome good-faith security research on Securenetes itself. Research that follows these rules is authorised
and will not be treated as an attack on us:

- Test only systems you own: your own installations and your own Securenetes **mirror** copies. Attacks run on
  mirrors, never on production systems or other people's customer data — that rule is the product's own, and it
  applies to research about the product too.
- Stop when you have found the problem. Do not access, modify or delete data that is not yours, do not degrade
  service for others, and do not use a found hole beyond the minimum proof needed to report it.
- Keep the details private until we publish the fix (coordinated disclosure below).

## Disclosure timeline

- **Acknowledgement:** within 3 business days.
- **Triage update:** within 14 days — whether it is real, its severity, and the fix plan.
- **Fix and disclosure:** we aim to ship a fix and publish a coordinated advisory within 90 days of the report.
  If a fix needs longer, we will say so and agree the date with you.
- We credit reporters in the advisory unless you ask to stay anonymous. There is no bug bounty at this time;
  reporting still gets the timeline above and credit.

## Supported versions

The latest release and the `main` branch are supported. Older releases: please upgrade — fixes land on `main`
and in the next release, not on old tags.
