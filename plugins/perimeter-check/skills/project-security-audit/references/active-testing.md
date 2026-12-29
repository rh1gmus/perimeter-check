# Active testing

`psaudit.sh active` runs a ZAP full scan from Docker. It sends thousands of attack requests, submits forms, and can create, change or delete data, send emails, fill logs and trip alarms.

Before running it, confirm all four with the user. An earlier general "yes, test it" does not cover them.

1. The exact address.
2. That they own it, or the name of the owner who agreed. For customer systems this should be in writing. Hosting providers have their own rules on testing.
3. That it is a test copy, or that they accept the risk to live data and have a backup.
4. A time when a slowdown is acceptable.

Prefer a staging copy. Never point it at a shared login page, a payment provider or another third party.

```bash
bash scripts/psaudit.sh active --evidence evidence.json --url https://staging.example \
  --confirm staging.example --authorized-by "Name of owner"
```

The user has to supply the host for `--confirm` and the name for `--authorized-by`. Do not fill them in from a guess. Both are recorded in the report.

It needs Docker and downloads the ZAP image (about 1 GB). It stops after 45 minutes at most. Results are added to the same evidence file under a new seal, so keep a copy of the earlier file. It does not log in, so pages behind a login are not tested; list that as a gap.

Active scanners report false alarms. Reproduce each critical or high alert by hand, with the user's agreement, before calling it confirmed.
