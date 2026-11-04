# fubaku

Self-hosted NAS core. Rust, single binary, SQLCipher-encrypted store.

fubaku serves files, a vault, shares, WebDAV, and CalDAV from one process over a
Unix socket behind nginx.

## Build

```sh
cargo build --release
```

## Test

```sh
cargo test --features test-faults
```

`test-faults` enables the crash-injection hook used by the durability tests.
Never ship a binary built with it.

## Run

```sh
fubaku --data /var/lib/fubaku init
fubaku --data /var/lib/fubaku user add --name alice
fubaku --data /var/lib/fubaku serve --socket /run/fubaku/core.sock --secure-cookie
```

See [deployment](docs/deployment.md) for the systemd unit, nginx ingress, and
container build. See [threat model](docs/threat-model.md) for the trust
boundaries.

## Status

Milestones M0–M7b are implemented. The 70-test suite passes on macOS, native
Linux ARM64, and emulated Linux x64.

Open: native amd64 deployment acceptance, real DAVx5 interoperability, the
plugin host (M8), an Android client (M9), and data migration (M10).

## License

MIT. See [LICENSE](LICENSE).
