# CDR Analysis

> Web application prototype exploring structured case and call-detail-record analysis workflows.

## Overview

This repository contains a browser-based frontend and a JavaScript server backend for experimentation with case management and data analysis interfaces.

## Local demo

With Node.js 22 and npm installed, run from the repository root

```sh
cd backend/server
npm ci
npm start -- --local-demo
```

Open http://127.0.0.1:3001 and register a synthetic account. Each launch uses a fresh temporary folder. Temporary files may remain on disk after exit. The demo disables the backend IP lookup route. Some pages still use external web resources. Use synthetic data only.

For a separately configured server, set JWT_SECRET privately for consistent sessions across restarts and ABUSEIPDB_API_KEY for optional IP enrichment. Never commit these values.

## Repository structure

| Directory | Description |
|---|---|
| [frontend/](frontend/) | Login, registration, case management and analysis screens |
| [backend/server/](backend/server/) | JavaScript server and package configuration |

## Data handling

Use only synthetic, anonymized or lawfully obtained records for authorized analysis. Do not commit real subscriber records, personal identifiers, credentials or confidential investigation material. This project does not itself authorize access to telecommunications records.

## Status

Development prototype. Security controls, access management, data retention and analytical correctness must be independently validated before any real-world use.

## Author

[Prathamesh Shelar](https://github.com/pssecurity1233)

## Contribute

**First task** · Test the local demo with synthetic case records. Document any differences between the registration, login and case screens.

[Check existing issues](https://github.com/pssecurity1233/CDR/issues) before opening a report. Include the environment, steps to reproduce, expected result and observed result. Omit credentials, personal records and confidential findings.

For a pull request, use a focused branch, describe the change and include the checks you ran. Keep unrelated formatting changes separate.
