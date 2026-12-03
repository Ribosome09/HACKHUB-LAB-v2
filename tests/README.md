# HACKHUB LAB v11 checks

GitHub Actions runs JavaScript syntax validation and the compatibility regression smoke checks before deploying the site.

Run locally from the repository root with Node.js 22 or later:

```bash
node --check script.js
node --check engine-v11.js
node --check workflow-v11.js
node --check tests/compatibility-smoke.js
node tests/compatibility-smoke.js
```

The smoke checks cover selected parser and output regressions. They are not a full browser end-to-end suite and do not establish parity with the complete Nmap, Linux, curl, or other real tools. Every result remains a local synthetic fixture; no real network or host operations are performed.
