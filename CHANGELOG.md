# Changelog

Versions are `MAJOR.MINOR.PATCH`. Before 1.0, MINOR adds features and PATCH only fixes bugs.

## 0.3.0 - 2026-12-13

- The full scan hint is shown only for a single host that answered.
- A warning before a scan that may take long, with `--syn` as the faster way.
- Open TLS ports say why they have no banner.
- Test that SYN replies with a wrong acknowledgement number are ignored.

## 0.2.0 - 2026-12-13

- SYN scan (`--syn`, `--rate`), falling back to a normal scan without `CAP_NET_RAW`.
- Banners identify services on unusual ports.
- A hint to scan all ports when only the common ones were scanned.

## 0.1.0 - 2026-12-13 (not tagged)

- TCP connect scan, banners, table and JSON output.
- Explanations in Turkish, Azerbaijani and English, chosen from the system language.
