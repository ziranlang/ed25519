import { native } from "ziran/host";

export interface KeyPair {
  publicKey: string;
  privateKey: string;
}

export type Failure = { ok: false; error: string };
export type Generated = { ok: true; keys: KeyPair } | Failure;
export type PublicKey = { ok: true; publicKey: string } | Failure;
export type Signature = { ok: true; signature: string } | Failure;
export type Verified = { ok: true; valid: boolean } | Failure;

export const generate: () => Generated = native("ed25519.generate");
export const publicKey: (privateKey: string) => PublicKey = native("ed25519.publicKey");
export const sign: (privateKey: string, message: string) => Signature =
  native("ed25519.sign");
export const verify: (
  publicKey: string,
  message: string,
  signature: string
) => Verified = native("ed25519.verify");
