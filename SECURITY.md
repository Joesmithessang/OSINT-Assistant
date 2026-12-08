# Security and deployment scope

The application is designed for one analyst on localhost. It binds to 127.0.0.1 and is not a hardened multi-user web service. Do not expose the port directly as an enterprise service without a separate authentication and deployment design.

API keys are stored in Windows Credential Manager or supplied through environment variables. The UI never returns their values. Reports, attachments and IOC inventories may contain sensitive investigation data; keep them out of source control.

Report suspected vulnerabilities privately to the repository maintainer using the repository's available private reporting channel. Do not include real credentials, private indicators or case artifacts in public issues. Reproduce bugs with sanitized fixtures when possible.
