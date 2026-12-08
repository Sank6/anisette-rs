# Architecture

`anisette-rs` provisions a Windows anisette identity and generates the headers
used by Apple account clients. Provisioning, authenticated state decoding, and
OTP generation are native Rust algorithms included in the repository along with
their protocol parameters.

## Runtime flow

Provisioning has four steps:

1. Derive a machine identity from explicit Windows hardware values.
2. Fetch SPIM from Apple's machine-provisioning service.
3. Authenticate SPIM and generate CPIM plus a private one-use session using fresh
   kernel entropy and the hardware binding.
4. Send CPIM to Apple, authenticate and decrypt PTM with the returned trust key,
   verify the session binding, and persist an authenticated native ADI file.

Header generation authenticates and decodes the stored file and computes the
OTP for the current 30-second time slot. Provisioning and header generation use
the same stored machine identity. `provision` reuses valid existing state and
rejects different hardware inputs without replacing that state.

## Machine identity

The device ID contains seven uppercase, eight-character MD5 prefixes separated
by periods. Its inputs are:

1. MAC address bytes
2. Little-endian volume serial
3. Windows ProductId bytes
4. Processor name bytes
5. BIOS version bytes
6. UTF-16LE computer name
7. UTF-16LE hardware profile GUID

The legacy device ID concatenates lowercase MD5 prefixes for the MAC address,
volume serial, byte-widened BIOS version, byte-widened processor name, and
ProductId. The local user ID is the uppercase first eight bytes of the MD5 of
the device ID.

Hardware values are always supplied explicitly. Linux hardware values are not
substituted for Windows values.

## Native ADI implementation

`src/native_adi` implements the packet authentication, AES key-schedule decoding,
hardware-dependent transforms, state-file key derivation, and Windows GrandSlam
OTP. These formulas and generic protocol parameters are adapted from the MIT
`apple-auth` implementation at the revision in `THIRD_PARTY_NOTICES.md`.
The parameters are included as fixed algorithm data.

Fresh provisioning uses `/dev/urandom`. Pending sessions are bounded to 32 and
consumed on finish, including failures. Secret-bearing owned buffers and session
material are zeroed on drop. Packet/file authentication, fixed field sizes, AES
key expansion, and the server's echoed session random are checked before use.

The file codec derives its key from a 20-byte hardware binding plus a random
file prefix. It checks an authenticated digest before decrypting the CBC body,
then validates the Windows profile's typed records. Files use version 3.
The persisted engine envelope contains `native_version: 1`, the machine
identity, hardware binding, and encoded file. It does not need the original
hardware JSON or root certificate for headers or service restart.

Exported OTP states also work through `NativeOtpProgram`.

## Provisioning transport

The client posts plist requests to:

- `/grandslam/MidService/startMachineProvisioning`
- `/grandslam/MidService/finishMachineProvisioning`

Requests carry AuthKitWin client metadata and the configured machine identity.
TLS uses hostname and chain validation plus the expected Apple root certificate
fingerprint. Redirects are disabled, requests have deadlines, and responses are
limited to 1 MiB.

Provisioning is anonymous and does not accept Apple account credentials.

## OTP generation

OTP generation decodes the stored seed and secondary key material, builds a
55-byte message from the seed and current 30-second time slot, and applies the
ADI-specific hash and AES CBC MAC. Counters are checked unsigned 32-bit values;
out-of-range clocks fail explicitly.

The final OTP contains an eight-byte prefix, a 16-byte proof, and a four-byte
suffix. Machine data is 60 bytes. The exported-state path uses the independently
verified Rust proof implementation.

## State

The default state directory is selected in this order:

1. `$ANISETTE_RS_HOME`
2. `$XDG_DATA_HOME/anisette-rs`
3. `~/.local/share/anisette-rs`

Directories must be owned by the current user with mode `0700`. Private files
must be regular files owned by the current user with mode `0600`. Writes use a
private temporary file, `fsync`, and atomic rename. An advisory lock covers the
lifetime of each state-store handle.

## HTTP service

The service binds to a loopback address and exposes:

| Route | Response |
| --- | --- |
| `GET /` | Fresh anisette headers |
| `GET /healthz` | Provisioning readiness |
| `GET /v3/client_info` | AuthKit client metadata |

Requests are handled serially. The service reads an existing provisioned state
and never contacts Apple's provisioning endpoints.
