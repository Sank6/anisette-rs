# anisette-rs

`anisette-rs` implements Apple anisette provisioning and header generation in
Rust. The repository includes the native algorithms and protocol parameters for
provisioning, authenticated stored-file decoding, and OTP generation.

## Requirements

- Linux
- Rust 1.90 or newer
- Apple's root certificate in DER format for provisioning
- Explicit Windows hardware inputs when creating a fresh identity

State directories must be owned by the current user with mode `0700`. Private
input and state files must use mode `0600`.

## Build

```sh
cargo build --release --locked
```

The executable is written to `target/release/anisette-rs`. Check capabilities with:

```sh
target/release/anisette-rs doctor
```

## Provision and generate headers

Provision a device into a state directory:

```sh
target/release/anisette-rs \
  --state-dir /path/to/native-device \
  provision --hardware /path/to/windows-hardware.json \
  --apple-root /path/to/AppleIncRootCertificate.cer
```

Provisioning contacts Apple's anonymous provisioning endpoints. An existing
provisioned device is reused, and state belonging to a different identity is
never replaced.

The hardware JSON uses `mac_address`, `volume_serial`, `product_id`,
`processor_name`, `bios_version`, `computer_name`, and `hardware_profile_guid`.
The byte fields are JSON arrays of byte values; the final two fields are strings.
The volume serial is an unsigned 32-bit integer. Values are supplied explicitly;
Linux hardware is not substituted. See [ARCHITECTURE.md](ARCHITECTURE.md).

Generate fresh anisette headers from the provisioned state:

```sh
target/release/anisette-rs \
  --state-dir /path/to/native-device \
  headers
```

Headers can also be generated directly from exported OTP state:

```sh
target/release/anisette-rs headers \
  --exported-state /path/to/native-otp-state.json
```

## Run the HTTP service

Serve headers from an existing provisioned identity:

```sh
target/release/anisette-rs \
  --state-dir /path/to/native-device \
  serve --port 6970
```

The service listens on loopback by default and provides:

- `GET /` for anisette JSON
- `GET /healthz` for readiness
- `GET /v3/client_info` for client metadata

For [iCloud-Keychain-for-Linux](https://github.com/Sank6/iCloud-Keychain-for-Linux):

```sh
export ICP_ANISETTE_URL=http://127.0.0.1:6970
icp login
```

## Other commands

The CLI can also derive Windows identity metadata. See the built-in help for
details:

```sh
target/release/anisette-rs --help
target/release/anisette-rs <command> --help
```

The protocol formulas and generic constants are adapted from the MIT-licensed
[apple-auth](https://github.com/apple-auth/apple-auth) implementation. Attribution
and the retained license are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Verification

```sh
cargo fmt --check
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
```

The default tests use public vectors and authored synthetic exchanges.
Additional verification tools are documented in [RESEARCH.md](RESEARCH.md).
Synthetic reference vectors can be reproduced with
[these drivers](research/native_reference/README.md).
