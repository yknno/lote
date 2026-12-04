import gleam/list
import gleam/string
import lote/oidc/pkce

// RFC 7636 Appendix B
const rfc_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

const rfc_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

pub fn s256_challenge_matches_rfc_7636_appendix_b_test() {
  assert pkce.s256_challenge(rfc_verifier) == rfc_challenge
  assert pkce.verify_s256(verifier: rfc_verifier, challenge: rfc_challenge)
}

pub fn verifier_is_43_to_128_unreserved_characters_test() {
  assert !pkce.is_valid_verifier("")
  assert !pkce.is_valid_verifier(string.repeat("a", 42))
  assert pkce.is_valid_verifier(string.repeat("a", 43))
  assert pkce.is_valid_verifier(string.repeat("a", 128))
  assert !pkce.is_valid_verifier(string.repeat("a", 129))

  // unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"
  let filler = string.repeat("a", 42)
  list.each(["A", "Z", "a", "z", "0", "9", "-", ".", "_", "~"], fn(char) {
    assert pkce.is_valid_verifier(filler <> char)
  })
  // Reserved, padding, whitespace and non-ASCII characters are not allowed
  list.each(["+", "/", "=", "%", " ", "\n", "é"], fn(char) {
    assert !pkce.is_valid_verifier(filler <> char)
  })
}

pub fn s256_challenge_is_exactly_43_base64url_characters_test() {
  assert pkce.is_valid_s256_challenge(rfc_challenge)
  assert pkce.is_valid_s256_challenge(
    pkce.s256_challenge(string.repeat("~", 128)),
  )

  // A SHA-256 digest always encodes to 43 characters, so other lengths
  // (including the 44-128 a verifier may have) can never match
  let shorter = string.drop_end(rfc_challenge, 1)
  assert !pkce.is_valid_s256_challenge("")
  assert !pkce.is_valid_s256_challenge(shorter)
  assert !pkce.is_valid_s256_challenge(rfc_challenge <> "A")
  assert !pkce.is_valid_s256_challenge(string.repeat("A", 128))

  // base64url without padding: no "+", "/", "=", nor the verifier-only "." / "~"
  list.each(["+", "/", "=", ".", "~", " "], fn(char) {
    assert !pkce.is_valid_s256_challenge(shorter <> char)
  })
}

pub fn verify_s256_rejects_wrong_or_malformed_verifiers_test() {
  // A well-formed verifier that is not the one the challenge was made from
  assert !pkce.verify_s256(
    verifier: string.repeat("a", 43),
    challenge: rfc_challenge,
  )
  // A malformed verifier never matches, even against its own digest
  let too_short = "too-short-verifier"
  assert !pkce.verify_s256(
    verifier: too_short,
    challenge: pkce.s256_challenge(too_short),
  )
  // The challenge is compared exactly, not case-insensitively
  assert !pkce.verify_s256(
    verifier: rfc_verifier,
    challenge: string.lowercase(rfc_challenge),
  )
}
