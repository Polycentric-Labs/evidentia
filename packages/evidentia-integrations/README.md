# evidentia-integrations

Output integrations for [Evidentia](https://github.com/polycentric-labs/evidentia). They push gaps to ticketing systems and publish gap and risk data to BI platforms.

## Provides

- **Jira**: create issues from open gaps and read their status back
- **ServiceNow**: create records from open gaps, in the `incident` table or in one that you name
- **Tableau** and **Power BI**: publish gaps, risks and collection runs as datasets
- **Alert channels**: mail and webhook messages for `evidentia conmon watch`

The OSCAL export is not in this package. `evidentia gap analyze --format oscal-ar` writes it.

## Install

```bash
pip install evidentia-integrations              # Jira, ServiceNow and the alert channels
pip install 'evidentia-integrations[tableau]'   # adds the Tableau client
pip install 'evidentia-integrations[powerbi]'   # adds the Microsoft sign-in library
pip install 'evidentia-integrations[all]'       # every optional library
```

License: Apache 2.0
