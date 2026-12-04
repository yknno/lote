//// PKCE (RFC 7636) with the S256 method, the only one this server accepts.
////
//// The authorization endpoint checks the client's `code_challenge` with
//// `is_valid_s256_challenge`, and the token endpoint checks the
//// `code_verifier` against the stored challenge with `verify_s256`. Every
//// function here depends only on its arguments, so the rules of the RFC are
//// tested directly instead of through HTTP or the database.

import gleam/bit_array
import gleam/crypto

/// The `code_challenge_method` value for S256 (RFC 7636 §4.3).
pub const s256_method = "S256"

/// RFC 7636 §4.1: a verifier is 43 to 128 characters long.
const verifier_min_length = 43

const verifier_max_length = 128

/// `BASE64URL(SHA256(verifier))` without padding is always 43 characters.
const s256_challenge_length = 43

/// RFC 7636 §4.2: `BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`.
pub fn s256_challenge(verifier: String) -> String {
  crypto.hash(crypto.Sha256, <<verifier:utf8>>)
  |> bit_array.base64_url_encode(False)
}

/// RFC 7636 §4.1: 43 to 128 characters from the unreserved set
/// `[A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"`.
pub fn is_valid_verifier(verifier: String) -> Bool {
  let bytes = <<verifier:utf8>>
  let length = bit_array.byte_size(bytes)
  length >= verifier_min_length
  && length <= verifier_max_length
  && all_bytes(bytes, is_unreserved)
}

/// The shape `s256_challenge` produces: exactly 43 characters of the
/// base64url alphabet (RFC 4648 §5), without padding. Anything else can never
/// match a verifier, so it is rejected when the code is requested rather than
/// when it is redeemed.
pub fn is_valid_s256_challenge(challenge: String) -> Bool {
  let bytes = <<challenge:utf8>>
  bit_array.byte_size(bytes) == s256_challenge_length
  && all_bytes(bytes, is_base64url)
}

/// RFC 7636 §4.6: recomputes the challenge from `verifier` and compares it
/// with the stored `challenge` in constant time. A malformed verifier never
/// matches.
pub fn verify_s256(
  verifier verifier: String,
  challenge challenge: String,
) -> Bool {
  is_valid_verifier(verifier)
  && crypto.secure_compare(<<s256_challenge(verifier):utf8>>, <<challenge:utf8>>)
}

fn is_unreserved(byte: Int) -> Bool {
  is_base64url(byte) || byte == 0x2E || byte == 0x7E
}

fn is_base64url(byte: Int) -> Bool {
  { byte >= 0x41 && byte <= 0x5A }
  || { byte >= 0x61 && byte <= 0x7A }
  || { byte >= 0x30 && byte <= 0x39 }
  || byte == 0x2D
  || byte == 0x5F
}

fn all_bytes(bytes: BitArray, allowed: fn(Int) -> Bool) -> Bool {
  case bytes {
    <<>> -> True
    <<byte, rest:bytes>> -> allowed(byte) && all_bytes(rest, allowed)
    _ -> False
  }
}
