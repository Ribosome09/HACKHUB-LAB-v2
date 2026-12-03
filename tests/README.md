# HACKHUB LAB v11 checks

The GitHub Actions workflow validates the JavaScript syntax on every push to `main` before deployment.

The same checks can be run locally from the repository root with Node.js 22 or later:

```bash
node --check script.js
node --check engine-v11.js
node --check workflow-v11.js
```

These checks validate JavaScript syntax only. They do not prove that every browser interaction, mission condition, or simulation workflow behaves correctly. Manual browser testing is still required.
