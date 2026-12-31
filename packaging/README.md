# Native Package Distribution & Release Verification

This directory provides native packaging templates and builders for `soar-agent` alongside signed release verification instructions.

## Verifying Official Release Binaries

Tagged releases (`v*`) publish `SHA256SUMS.txt` and GitHub artifact build provenance attestations (`actions/attest-build-provenance`).

```bash
# 1. Verify SHA-256 checksum
sha256sum -c SHA256SUMS.txt --ignore-missing

# 2. Verify GitHub build provenance attestation
gh attestation verify soar-agent --repo str8sec/str8
```

## Debian / Ubuntu (`.deb`)

Build a local `.deb` package from a compiled `soar-agent` binary:

```bash
./packaging/deb/build-deb.sh \
  --binary agent-rs/target/x86_64-unknown-linux-musl/release/soar-agent \
  --version 1.6.0 \
  --arch amd64 \
  --out dist/
```

Install with:

```bash
sudo apt install ./dist/soar-agent_1.6.0_amd64.deb
```

## Homebrew (macOS & Linux)

The formula template lives at [`homebrew/soar-agent.rb`](homebrew/soar-agent.rb). Update the `version` and `sha256` fields from `SHA256SUMS.txt` for each release tag when publishing to a Homebrew tap (`str8sec/homebrew-tap`).

## Windows (Winget)

The Winget portable manifest template lives at [`winget/str8sec.SoarAgent.yaml`](winget/str8sec.SoarAgent.yaml). Update `PackageVersion`, `InstallerUrl`, and `InstallerSha256` from `SHA256SUMS.txt` before submitting to `microsoft/winget-pkgs`.
