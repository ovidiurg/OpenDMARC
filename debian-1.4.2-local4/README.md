# OpenDMARC 1.4.2-5+local4 for Debian 13 (trixie)

Patch set applied to the Debian `opendmarc` 1.4.2-5 source package for the
`pinkaddress.org` mail host. It brings the package in line with the 2026
OpenDMARC security fixes and adds three fixes that do not exist upstream
yet.

The patches are ordered; apply with `patch -p1` after the Debian quilt
patches (or add them to `debian/patches/series`).

## A. Backported fixes (taken from upstream)

| Patch | Fix | Upstream reference |
|---|---|---|
| `0001-spf-ipv6-null.patch` | CVE-2026-100890 — NULL+1 in `opendmarc_spf_ipv6_explode()` | PR #276, commit `fda8e16` (merged 2025-05-04) |
| `0002-spf2-mailfrom-domain.patch` | CVE-2026-101281 — SPF `env_from`/`helo_dom` ordering | PR #328, commit `a9a87bd` (merged) |
| `0004-opendmarc-multi-record.patch` | CVE-2026-101280 — multiple DMARC TXT records must be discarded | `develop` commit `d3a63b0` (backport to 1.4.2) |

Note: CVE-2026-101014 is already fixed in Debian 1.4.2-5; no patch is
needed.

## B. New fixes written for this build (not upstream)

| Patch | Fix | CVE / issue | Status |
|---|---|---|---|
| `0003-opendmarc-idna-from-domain.patch` | IDNA2008/UTS-46 conversion of the From domain before policy lookup and alignment (libidn2) | CVE-2026-100891, CVE-2026-101015 | submitted upstream as PR #448 |
| `0005-opendmarc-pct-overflow.patch` | range-check `pct` before narrowing to 32 bits | CVE-2026-101279 | submitted upstream as PR #448 |
| `0006-opendmarc-dmarc1-only.patch` | only `v=DMARC1` records participate in discovery | CVE-2026-101017 | submitted upstream as PR #448 |
| `0007-opendmarc-ignore-invalid-optional-tags.patch` | invalid optional tags are ignored instead of failing the whole record; fixes the `rf=iodef` bit typo | CVE-2026-101016 | submitted upstream as PR #448 |
| `0008-opendmarc-dns-temperror-defer.patch` | temporary DNS RCODEs (`SERVFAIL`, `REFUSED`, `FORMERR`, `NOTIMP`) become `DMARC_DNS_ERROR_TMPERR`; with `RejectFailures` the message is deferred as `dmarc=temperror` instead of `dmarc=none` | issue #453 (no CVE) | branch `security/dmarc-servfail-temperror` |
| `0009-opendmarc-ar-bounds.patch` | bound `n` to `MAXARESULTS` and `r` to `MAXPROPS` in `ares_parse()` | issue #441 (plus an unreported `MAXPROPS` variant) | branch `security/ar-props-bounds` (`n` is already bounded in `develop` by `0f21a2f`; `r` is new) |
| `0010-opendmarc-spf-hbuf-copy.patch` | copy the SPF domain with `strlcpy()` instead of `memcpy(sizeof hbuf)` | issue #443 | branch `security/spf-dns-hbuf` |

## C. Not fixed here

| Item | Reason |
|---|---|
| CVE-2026-101278 (PSL wildcard) | logic bug in `opendmarc_get_tld()`; no upstream fix and no configuration switch |
| libspf2 CVE-2023-42118 | open in trixie, but the internal SPF path is disabled (`SPFSelfValidate false`) and policyd-spf is the Python implementation; not reachable on this host |

## Build (trixie)

```sh
apt-get source opendmarc
cd opendmarc-1.4.2
for p in debian-1.4.2-local4/patches/*.patch; do patch -p1 < "$p"; done
sed -i '1s/1\.4\.2-5/1.4.2-5+local4/' debian/changelog
dpkg-buildpackage -us -uc -b
```

Build dependencies: the Debian `Build-Depends` plus `libidn2-dev`
(patch `0003`).

## Validation

- Debian test suite: **7/7** (`test_parse_to_buf`, `test_finddomain`,
  `test_dmarc_fetch`, `test_dmarc_parse`, `test_tld`, `test_alignment`,
  `test_xml_parse`).
- Stub resolver: `SERVFAIL`/`REFUSED` → `TRY_AGAIN`, `NXDOMAIN` →
  `HOST_NOT_FOUND`, `NOERROR` without answer → `NO_DATA`.
- `ares_parse()` rejects 17 results and 17 properties, accepts 15.
- Filter: `RejectFailures true` + `DMARC_DNS_ERROR_TMPERR` →
  `dmarc=temperror`, `SMFIS_TEMPFAIL`; `RejectFailures false` keeps the
  previous `dmarc=none`/accept behaviour.
- `develop`-based fix branches pass the upstream test suite: **10/10**.

## Packages

The GitHub release carries unsigned amd64 packages built on Debian 13
from the Debian source package plus these patches:

- `opendmarc_1.4.2-5+local4_amd64.deb`
- `libopendmarc2t64_1.4.2-5+local4_amd64.deb`
- `libopendmarc-dev_1.4.2-5+local4_amd64.deb`
- `opendmarc-dbgsym_1.4.2-5+local4_amd64.deb`
- `libopendmarc2t64-dbgsym_1.4.2-5+local4_amd64.deb`

Verify with the attached `SHA256SUMS`. The packages are not signed and
are not a substitute for a Debian security update; pin them with
`apt-mark hold` on hosts that install them.
