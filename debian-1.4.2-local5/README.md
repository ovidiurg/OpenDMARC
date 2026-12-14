# OpenDMARC 1.4.2-5+local5 for Debian 13 (trixie)

Patch set applied to the Debian `opendmarc` 1.4.2-5 source package on a
Debian 13 (trixie) mail server. It brings the package in line with the 2026
OpenDMARC security fixes and adds the fixes that do not exist upstream.

The patches are ordered; apply with `patch -p1` after the Debian quilt
patches have been applied (see "Build" below).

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
| `0009-opendmarc-ar-bounds.patch` | bound `n` to `MAXARESULTS` and `r` to `MAXPROPS` in `ares_parse()` | issue #441 (plus an unreported `MAXPROPS` variant) | branch `security/ar-props-bounds` |
| `0010-opendmarc-spf-hbuf-copy.patch` | copy the SPF domain with `strlcpy()` instead of `memcpy(sizeof hbuf)` | issue #443 | branch `security/spf-dns-hbuf` |
| `0011-opendmarc-psl-wildcard.patch` | under a PSL wildcard rule the wildcard-matched label is part of the public suffix, so the organizational domain is the rule plus two labels; the old code returned one label less and grouped separate tenants together | **CVE-2026-101278** | branch `security/psl-wildcard-orgdomain`; also fixes `test_tld` case 4 |


## Build from upstream develop (non-Debian)

If you do not want the Debian packaging, build the upstream `develop`
branch and add the same fixes from the fork:

```sh
git clone https://github.com/trusteddomainproject/OpenDMARC
cd OpenDMARC
git checkout develop

git remote add fork https://github.com/ovidiurg/OpenDMARC
git fetch fork security/dmarc-servfail-temperror security/ar-props-bounds \
             security/spf-dns-hbuf security/psl-wildcard-orgdomain
git merge fork/security/dmarc-servfail-temperror \
          fork/security/ar-props-bounds \
          fork/security/spf-dns-hbuf \
          fork/security/psl-wildcard-orgdomain

autoreconf -fi
./configure
make -j"$(nproc)"
make check
sudo make install
```

`develop` already contains the multi-record fix and a different RFC 9989
code base, so the patch files above are only needed for the 1.4.2
packaging. The IDNA fix needs `libidn2`. Use `./configure
--disable-live-testing` if the tests must not query live DNS.

## C. Not fixed here

| Item | Reason |
|---|---|
| libspf2 CVE-2023-42118 | open in trixie, but the internal SPF path is disabled (`SPFSelfValidate false`) and policyd-spf is the Python implementation; not reachable on this host |

## Build (trixie)

The patches are written against the **Debian source tree with its quilt
patches applied**.

```sh
# 1. build environment
sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources
apt-get update
apt-get build-dep -y opendmarc
apt-get install -y libidn2-dev quilt

# 2. get the Debian source and apply its own patches
mkdir -p ~/cve-build && cd ~/cve-build
apt-get source opendmarc
cd opendmarc-1.4.2
quilt push -a            # apply debian/patches

# 3. apply this patch series in order
for p in /path/to/debian-1.4.2-local5/patches/*.patch; do
	patch -p1 < "$p" || exit 1
done

# 4. bump the version and build
sed -i '1s/1\.4\.2-5/1.4.2-5+local5/' debian/changelog
dpkg-buildpackage -us -uc -b
```

The packages end up in `~/cve-build/`. Install with:

```sh
sudo dpkg -i libopendmarc2t64_1.4.2-5+local5_amd64.deb \
             opendmarc_1.4.2-5+local5_amd64.deb
sudo apt-mark hold opendmarc libopendmarc2t64
sudo systemctl restart opendmarc
```

Do **not** let `apt` replace them with the archive build of the same
version: keep the packages on hold and unhold only when Debian ships an
update that contains the fixes.

## Validation

- Debian test suite: **7/7** for `+local5`.
- `test_tld_wildcard`: **8/8** against the `+local5` library (ordinary,
  wildcard and exception PSL rules).
- `make check` on the patched `develop` branches: **11/11**.
- Filter behaviour: `RejectFailures true` + `DMARC_DNS_ERROR_TMPERR` →
  `dmarc=temperror`, `SMFIS_TEMPFAIL`; SERVFAIL → SMTP **451** in a full
  Postfix+milter test; `RejectFailures false` keeps `dmarc=none`/accept.

## Packages

Prebuilt packages: [debian-1.4.2-5+local5-trixie](https://github.com/ovidiurg/OpenDMARC/releases/tag/debian-1.4.2-5%2Blocal5-trixie).

The GitHub release carries unsigned amd64 packages built on Debian 13
from the Debian source package plus these patches:

- `opendmarc_1.4.2-5+local5_amd64.deb`
- `libopendmarc2t64_1.4.2-5+local5_amd64.deb`
- `libopendmarc-dev_1.4.2-5+local5_amd64.deb`
- `opendmarc-dbgsym_1.4.2-5+local5_amd64.deb`
- `libopendmarc2t64-dbgsym_1.4.2-5+local5_amd64.deb`

Verify with the attached `SHA256SUMS`. The packages are not signed and are
not a substitute for a Debian security update.
