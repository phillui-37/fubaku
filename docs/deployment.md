# Deployment (M2)

Target: Ubuntu 26 amd64, 2 GiB RAM, WireGuard and nginx already installed.

## Build

The server is built in a Linux container for `x86_64-unknown-linux-gnu`. On this Mac:

```sh
cargo build --release --target x86_64-unknown-linux-gnu
```

The macOS build is for tests only. There is no musl target.

## Install

```sh
sudo useradd --system --home /var/lib/fubaku --shell /usr/sbin/nologin fubaku
sudo install -d -m 0700 -o fubaku -g fubaku /var/lib/fubaku
sudo install -m 0755 target/x86_64-unknown-linux-gnu/release/fubaku /usr/local/bin/fubaku
```

Initialise. The recovery key prints once. Store it offline.

```sh
sudo -u fubaku fubaku --data /var/lib/fubaku init
```

Add a user. Only accounts can log in. There is no web sign-up.

```sh
sudo -u fubaku fubaku --data /var/lib/fubaku user add --name alice
```

## systemd

Install `deploy/fubaku.service` as `/etc/systemd/system/fubaku.service`.
It creates `/run/fubaku`, runs as `fubaku`, and reads the host password from
the terminal at start. It caps memory at 384 MiB soft and 448 MiB hard.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now fubaku
```

If the service starts without a terminal, it reads the password from standard
input. Do not put the password in the unit file or the environment.

## nginx

Install `deploy/nginx-fubaku.conf` as `/etc/nginx/sites-available/fubaku`,
symlink it into `sites-enabled`, set the certificate paths, then:

```sh
sudo nginx -t && sudo systemctl reload nginx
```

Key points. The core trusts `X-Forwarded-For` only when the request arrives on
the Unix socket. Any direct TCP request ignores that header. The socket is mode
0660, owned by root with the nginx worker group. `proxy_request_buffering off`
and `proxy_buffering off` keep plaintext uploads and downloads out of nginx
temporary files. `client_max_body_size 0` is set only on transfer routes.

The socket path must be `/run/fubaku/core.sock`. If nginx runs as `www-data`,
add `www-data` to the `fubaku` group, or set the socket group to `www-data`.

## Verify

```sh
curl --unix-socket /run/fubaku/core.sock http://localhost/api/v1/me
# 401 without a session

curl -c /tmp/jar -H 'content-type: application/json' \
  -d '{"username":"alice","password":"..."}' \
  --unix-socket /run/fubaku/core.sock http://localhost/api/v1/login
curl -b /tmp/jar --unix-socket /run/fubaku/core.sock http://localhost/api/v1/whoami
```

## MFA

1. Log in.
2. `POST /api/v1/mfa/totp/enroll` returns `secret` and `otpauth_url`.
3. Add the secret to an authenticator.
4. `POST /api/v1/mfa/totp/activate` with the current 6-digit code.
5. From then on, `POST /api/v1/login` returns `mfa_required` and a challenge. Finish with `POST /api/v1/login/totp`.

WebAuthn is not implemented yet. TOTP is the only MFA factor in M2.

## App passwords

`POST /api/v1/app-passwords` with a web session returns the token once. The token
works as `Authorization: Bearer ...` and cannot call account endpoints.

## Test x64 Linux with Compose

[compose.test-amd64.yaml](../compose.test-amd64.yaml) runs the existing suite with
`platform: linux/amd64` and Rust 1.98.1 on Debian Bookworm. It mounts the checkout
read-only and uses separate named volumes for the x64 build and Cargo caches.
Run these commands from the repository root on the Linux container host:

```sh
# Confirm the Compose configuration and x64 compiler before building.
sudo docker compose -f compose.test-amd64.yaml config --quiet
sudo docker compose -f compose.test-amd64.yaml run --rm test-amd64 rustc -vV

# Run the suite; the command returns its exit status.
sudo docker compose -f compose.test-amd64.yaml run --rm test-amd64
```

The service requires `uname -m` to report `x86_64` and the Rust compiler host to
report `x86_64-unknown-linux-gnu`. The test command uses `--locked` and
`--features test-faults`. This is a test service, not a production service.

On an ARM64 Linux host, `platform` selects the image architecture. QEMU and
binfmt must also be installed on that host. For the local Ubuntu 26.04 ARM64
VMware guest, install:

```sh
sudo apt-get update
sudo apt-get install docker.io docker-compose-v2 qemu-user qemu-user-binfmt
sudo systemctl enable --now docker
```

Rosetta is not used. A compiler crash before the suite starts is an emulator or
toolchain blocker, not a failed application test. An emulated x64 pass does not
prove native amd64 performance, Ubuntu userspace behavior, or the 2 GiB server
resource limit. This container uses Debian userspace even on an Ubuntu host.

User-mode result on 2026-10-29: Compose configuration validation passed and Docker
confirmed the image as `linux/amd64`. Under QEMU 10.2.1 user-mode emulation in the
ARM64 VMware guest, `rustc -vV` exited 139 (SIGSEGV), before any application test
ran. See the [failed run log](../target/m7b-linux-amd64-compose.log) and
[image evidence](../target/vmware-ubuntu26/amd64-image-evidence.log), both local-only.

Full-system result on 2026-10-30: the same Compose service passed **70 tests,
zero failures, zero ignored**, with no compiler warnings. QEMU 10.2.1 TCG booted
an Ubuntu 26.04.1 x86_64 guest inside the VMware ARM64 guest. Docker ran the amd64
Rust image inside that x64 guest, without user-mode binfmt translation or Rosetta.
Both compiler probes passed. The build took 26m 59s; the command exited 0.

See the [full test log](../target/m7b-linux-amd64-fullsystem.log) and
[local QEMU usage notes](../target/qemu-amd64/README.md). All 35 application and
dependency files matched the passing ARM64 snapshot. The guest used 2 GiB RAM
and 1 GiB swap. This establishes an emulated x64 functional pass, not native
amd64 performance or production resource acceptance. The container still uses
Debian Bookworm userspace. Both test guests and their caches were removed during
the user-requested cleanup on 2026-10-30; the logs and scripts remain.
The same Compose command can run on a native amd64 Linux host without QEMU.

Keep the named volumes for later runs. To remove them explicitly:

```sh
sudo docker compose -f compose.test-amd64.yaml down --volumes
```

## Build and test in a Linux container (podman)

The development host is macOS arm64. The target is Ubuntu 26 amd64. Use podman
with the Rust image to build and test for the target platform. This also proves
that the vendored SQLCipher and OpenSSL build works on Linux.

```sh
# Tests, target architecture
podman run --rm --platform linux/amd64 \
  -v "$PWD":/w:Z -w /w \
  rust:1.98-bookworm \
  cargo test --features test-faults

# Release binary for Ubuntu 26 amd64
podman run --rm --platform linux/amd64 \
  -v "$PWD":/w:Z -w /w \
  rust:1.98-bookworm \
  cargo build --release --target x86_64-unknown-linux-gnu
```

The first run compiles SQLCipher and OpenSSL inside the container. Keep the
build cache outside the workspace if disk is tight:

```sh
podman volume create fubaku-cargo
podman run --rm --platform linux/amd64 \
  -v "$PWD":/w:Z -v fubaku-cargo:/usr/local/cargo \
  -w /w rust:1.98-bookworm cargo test --features test-faults
```

`podman compose` is available on the development host. It is the intended way
to bring up nginx plus the core later for integration tests. Do not use it to
replace the systemd unit on the NAS.

Do not test with the macOS binary and call it done. The target is Linux.
