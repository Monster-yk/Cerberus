# Container image scanning

```sh
cerberus scan image alpine:3.19                  # registry (Docker credentials are used)
cerberus scan image ./app.tar                    # docker save output
cerberus scan image ./oci-layout/ --sbom img.cdx.json
```

The image is never run. `go-containerregistry` streams each layer's tar;
the scanner keeps only what it needs:

1. **OS**: `/etc/os-release` (or `/usr/lib/os-release`) gives the OSV
   ecosystem: `Debian:12`, `Ubuntu:22.04`, `Alpine:v3.19`.
2. **Packages**: `/var/lib/dpkg/status` (and distroless
   `/var/lib/dpkg/status.d/*`) or `/lib/apk/db/installed`, as they stand in
   the final filesystem. Whiteouts (`.wh.name`, `.wh..wh..opq`) are applied.
   Packages are reported under their **source** package (`libssl3` →
   `openssl`), because distro advisories are keyed that way.
3. **Matching**: the SCA engine with distro version ordering: dpkg
   (`epoch:upstream-revision`, `~` sorts first) and apk (`_rc` before
   release, `_p` after, then `-rN`). Advisories for another release
   (`Debian:11`) do not match a `Debian:12` package.
4. **Secrets in layers**: every text file under 1 MiB in every layer is run
   through the secret rules, *including files a later layer deleted*. A
   deleted file is still in the image and anyone who pulls it can extract
   it. Vendor paths (`/usr/share`, site-packages, CA bundles) are skipped.
5. **SBOM**: CycloneDX with `pkg:deb/debian/...?distro=debian-12` and
   `pkg:apk/alpine/...` purls.

Limits: 256 layers, 64 MiB per package database, 1 MiB per file checked
for secrets. RPM-based images (Fedora, RHEL, Amazon Linux) are detected but
not matched yet; the CLI warns.

## Offline matching

With `--db`/`CERBERUS_VULNDB_URL` the local mirror is used. Add the distro
ecosystems to the mirror: `VULNDB_ECOSYSTEMS=Go,npm,PyPI,Maven,crates.io,Debian,Alpine,Ubuntu`.
The Debian and Ubuntu dumps are large (hundreds of MB).
