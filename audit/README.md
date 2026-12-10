# Ed25519 source security audit

Source follow-up at `18ab59f`. Reviewed the shared C generate, derive-
public, sign and verify paths and registration for Linux, Android and WASM.
Current fingerprints in `report.json` cover `keys.ts`, `native.json`,
`openssl.c` and `zx-package.json`.
Key and signature hex sizes are checked before provider calls. Message
length is bounded in code units and UTF-8 bytes. Verify screens noncanonical
and small-order public key coordinates before OpenSSL import. Native seed,
message and hex scratch buffers are cleansed on return. The runtime keeps
hex key strings in ordinary managed memory.

## Earlier provider review

An internal authored source review of this module, kept separate from tests,
benchmarks and self-reporting. It records what was reviewed, the findings with
line and run evidence, and the limits of the review. This is not an external
independent audit and makes no such claim.

## Scope and method

Files reviewed at `fce6242a64e818957e6d7c97d2dd3074c611c129` were
`keys.ts`, `openssl.c`, `web.ts`, `service.json` and `zx-package.json`.
The review covered the native and browser provider boundaries, request parsing
and limits, key handling and cleansing, dependency pinning and the algorithm
level.

Method: full line review of each file, then focused verification. A temporary
web-provider probe checked accepted/rejected behavior for empty, binary,
malformed, wrong-length and forged inputs (11/11 checks, desktop_run
e102f5a26cfaee9d779748ffebcee26a2662, probe deleted after review); native boundary probes covered 10
checks through the public API (desktop_run c9bac0398b3f4b3842ff3f53bca8db6be4ee); the
cross-implementation matrix verified that @noble/curves and the native
OpenSSL provider verify each other's signatures in both directions
(desktop_run 67fe2b2d8745c70c4e3b3573feb29c301ca2); all four module C providers compile clean with
-Wall -Wextra (desktop_run 930870bc8f4b9bbecc94686eb9922e2324e2). No exploit or reproduction work was
performed and none is needed here.

Verified strength recorded during review: the native provider's
`public_key_candidate` table (openssl.c:83) was re-checked by direct
RFC 8032 big-integer arithmetic. It contains exactly the small-order
y-coordinate set {0, 1, y8, p-y8} (order 4, identity, order 8, order 8) plus a
scan that rejects the representable non-canonical range [p-1, 2^255-1], which
also covers y = p-1. The review verified y8 + (p-y8) = p directly. The former
browser provider verified with `{ zip215: false }` (`web.ts:82`), matching
@noble/curves 2.4.0 strict validation (coordinate range, small-order
rejection, scalar below the group order).

## Findings

See report.json for the machine-readable list with evidence. Summary:

- ED25519-1 (low, accepted): guest hex strings can retain secret copies for
  their normal runtime lifetimes. The shared C provider cleanses its seed,
  message and hex scratch buffers.
- ED25519-2 (low, open): no standing test suite ships with this module; the
  interop and boundary evidence above comes from review probes that were
  removed after the audit.

## Exclusions

- The scope covered the OpenSSL integration boundary and excluded libcrypto
  internals. The earlier interoperability probe used `@noble/curves` 2.4.0
  as the independent peer.
- No side-channel, timing, fuzzing or penetration testing was performed; the
  owner scoped this audit to source review with safe accepted/rejected
  coverage.
- The mesh envelope, key persistence and transport layers are owned elsewhere
  and were not reviewed here.

## Verification log

- desktop_run e102f5a26cfaee9d779748ffebcee26a2662: temporary browser-provider boundary probe, 11/11
  checks, deleted after the review.
- desktop_run c9bac0398b3f4b3842ff3f53bca8db6be4ee: native boundary probes through the public API
  (10 checks).
- desktop_run 67fe2b2d8745c70c4e3b3573feb29c301ca2: cross-implementation matrix; noble and native Ed25519
  signatures verify in both directions.
- desktop_run 930870bc8f4b9bbecc94686eb9922e2324e2: all four module C providers compile clean with
  -Wall -Wextra.

The Android host dependency follow-up reviewed `40aebcb`.
The shared host resolves app Java classes through the application class
loader on native-created threads. The provider source files matched
their review hashes and the manifest pins match the current cohort.

The package dependency follow-up reviewed `df08a92`. The
manifest aligns the exact dependency commits with the shared C bytes
revision. The previously reviewed provider source hashes matched.

The SDK follow-up reviewed `a1c42a5`. The Text pin preserves the byte-length
function used by key parsing.

The declaration refresh advances the peer manifest pins for
ziran/bytes@346b36e1d0ea, ziran/host@3e9b517b8be8, ziran/text@699ee8292af7.

The manifest follow-up at `9dc9a11939d0` verified the description edit.
All other manifest fields and reviewed source fingerprints matched.
