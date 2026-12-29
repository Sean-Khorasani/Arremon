# Vendored rules and engine configs

- `coreruleset/` is **OWASP Core Rule Set v4.32.0** (Apache-2.0, see
  `coreruleset/LICENSE`), copied from the upstream `coreruleset` repository:
  `rules/*.conf`, `rules/*.data` and `crs-setup.conf.example` (renamed
  `crs-setup.conf` unchanged). No CRS rules were modified.
- `../conf/modsecurity.conf-recommended` is from **ModSecurity v3.0.19**
  (Apache-2.0, see `../conf/LICENSE.modsecurity`).
- `../conf/coraza.conf-recommended` is from **OWASP Coraza v3.9.0**
  (Apache-2.0, see `../conf/LICENSE.coraza`).
- `../conf/unicode.mapping` is from **ModSecurity v3.0.19** (Apache-2.0).
- `../conf/custom-rules.conf` contains the small lab-specific rule layer
  (response DLP rule 900100, SSTI 900101, SSRF 900102, CRLF 900103 and a
  scanner-alert 900104) loaded after CRS by both engines.

Pinned upstream versions (2026-12-29):
`owasp-modsecurity/ModSecurity v3.0.19`, `corazawaf/coraza v3.9.0`,
`coreruleset/coreruleset v4.32.0`.
