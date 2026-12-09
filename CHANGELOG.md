# Changelog

Notable changes for analysts and operators. Each release's image is published as
`ghcr.io/bayanilla/cyberterrainprioritization:<version>`. Reports keep the version they were made with; analyze
again to get a release's changes.

## Unreleased

- F5 BIG-IP administrator activity: configuration changes (mcpd), tmsh and iControl REST commands, and sign-ins, failed sign-ins and sign-outs (pam_audit, pam_bigip_authz, sshd) from /var/log/audit and /var/log/secure are read into one table, `normalized/f5_admin.parquet` (and `.csv`), with a column guide `normalized/f5_admin.md` for querying the folder with DuckDB or an LLM agent. Sign-ins from addresses with IDS/IPS alerts or IOC matches, from outside, or after password guessing, changes made in those sessions, `util bash`, and changes to accounts, logging or security policy are flagged; the report has a "BIG-IP administrator activity" section and `results.json` an `f5_admin` key. A run with only these logs is accepted.
- ZIP and TAR bundles (`.zip`, `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`, `.tar.xz`, and Zstandard on Python 3.14+), also inside each other, are unpacked into a private temporary folder and their files read by the usual readers, from the CLI and the upload page. Each file is named by its archive path (`outer.zip!site/inner.zip!logs/conn.log`) in the inputs table and in every record's `source`. Unsafe names, links, devices, password-protected or damaged entries, repeated names and entries over the run's limits are skipped and listed, with the reason, in the technical report and `results.json` (`bundles`); safe files beside them are still read. A failed case analysis no longer deletes the files uploaded into the case.
- First version under the Cyber Terrain Prioritization name.
