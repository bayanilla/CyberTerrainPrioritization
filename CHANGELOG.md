# Changelog

Notable changes for analysts and operators. Each release's image is published as
`ghcr.io/bayanilla/cyberterrainprioritization:<version>`. Reports keep the version they were made with; analyze
again to get a release's changes.

## Unreleased

- ZIP and TAR bundles (`.zip`, `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`, `.tar.xz`, and Zstandard on Python 3.14+), also inside each other, are unpacked into a private temporary folder and their files read by the usual readers, from the CLI and the upload page. Each file is named by its archive path (`outer.zip!site/inner.zip!logs/conn.log`) in the inputs table and in every record's `source`. Unsafe names, links, devices, password-protected or damaged entries, repeated names and entries over the run's limits are skipped and listed, with the reason, in the technical report and `results.json` (`bundles`); safe files beside them are still read. A failed case analysis no longer deletes the files uploaded into the case.
- First version under the Cyber Terrain Prioritization name.
