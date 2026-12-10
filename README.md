# Ed25519

Import `keys.ts` to bind the optional synchronous signing natives. It generates
keys, derives public keys, signs UTF-8 messages and verifies signatures. The
application owns its keys and supplies the private seed for each signing request.

`privateKey` is the 32-byte seed, `publicKey` is the raw 32-byte public key, and
`signature` is the 64-byte detached signature. The module emits lowercase hex
and accepts either case. It signs messages up to 1 MiB of UTF-8, including
embedded NUL characters, with pure Ed25519. `verify` returns
`{ok:true,valid:false}` for a well-formed request with an invalid signature and
`{ok:false,error}` for a request or provider failure.

```ts
import {sign} from "../../modules/ed25519/keys";

function deviceSigner(privateKey:string):(message:string)=>string|undefined {
  return (message:string) => {
    const result=sign(privateKey,message);
    return result.ok?result.signature:undefined;
  };
}
```

The same OpenSSL C provider builds for Linux, Android and browser WebAssembly.
Linux uses `libcrypto >= 3.0.0`, Android uses the per-ABI dependencies produced
by `sh modules/mldsa44/prepare-android.sh`, and web builds the pinned OpenSSL
sources with Emscripten. The browser supplies randomness for key generation.
Target builds link Ed25519 when the ZX image uses its natives.
