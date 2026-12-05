//// Redirect URIs: which ones a client may register, and whether the
//// `redirect_uri` of an authorization or token request matches one of them.
////
//// - A redirect URI is an absolute `https` URI, or a plain `http` URI on the
////   loopback interface (RFC 8252 §7.3, §8.3). It has no fragment (RFC 6749
////   §3.1.2) and no userinfo. Private-use URI schemes (RFC 8252 §7.1) are
////   not supported.
//// - A requested URI must equal a registered one, character for character
////   (RFC 9700 §2.1). The only exception is for native apps: a loopback IP
////   literal matches on any port, because the app listens on whatever port
////   the operating system gives it at the time of the request (RFC 8252
////   §7.3). `localhost` is matched exactly like any other host (RFC 8252
////   §8.3).
////
//// Nothing here touches the database, so the rules can be tested directly.

import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri.{type Uri}

/// The longest redirect URI that can be registered, in bytes.
pub const max_bytes = 2048

/// Returns `raw` unchanged when a client may register it as a redirect URI,
/// or the reason it may not.
pub fn validate(raw: String) -> Result(String, String) {
  case
    raw != "" && string.trim(raw) == raw && !contains_whitespace(raw),
    bit_array.byte_size(<<raw:utf8>>) <= max_bytes
  {
    False, _ -> Error("Redirect URI must be a non-empty URI without whitespace")
    True, False ->
      Error(
        "Redirect URI must be at most " <> int.to_string(max_bytes) <> " bytes",
      )
    True, True ->
      case uri.parse(raw) {
        Error(_) -> Error("Invalid redirect URI syntax")
        Ok(parsed) ->
          case parsed.fragment, parsed.userinfo, valid_port(parsed.port) {
            Some(_), _, _ -> Error("Redirect URI must not contain a fragment")
            _, Some(_), _ -> Error("Redirect URI must not contain userinfo")
            _, _, False -> Error("Redirect URI has an invalid port")
            None, None, True ->
              case parsed.scheme, parsed.host {
                Some("https"), Some(host) ->
                  case string.trim(host) != "" {
                    True -> Ok(raw)
                    False -> Error("HTTPS redirect URI must include a host")
                  }
                Some("http"), Some(host) ->
                  case is_loopback_host(host) {
                    True -> Ok(raw)
                    False ->
                      Error(
                        "HTTP redirect URI is only allowed for loopback hosts",
                      )
                  }
                _, _ ->
                  Error("Redirect URI must use https or an http loopback host")
              }
          }
      }
  }
}

/// For web apps: whether `requested` is one of the `registered` URIs,
/// compared as strings.
pub fn matches_exactly(registered: List(String), requested: String) -> Bool {
  case validate(requested) {
    Error(_) -> False
    Ok(_) -> list.contains(registered, requested)
  }
}

/// For native apps: like `matches_exactly`, except that a loopback IP literal
/// URI also matches a registered one with the same host, path and query on
/// another port, or with no port at all.
pub fn matches_for_native_app(
  registered: List(String),
  requested: String,
) -> Bool {
  case validate(requested) {
    Error(_) -> False
    Ok(_) ->
      list.contains(registered, requested)
      || matches_loopback_on_any_port(registered, requested)
  }
}

fn matches_loopback_on_any_port(
  registered_uris: List(String),
  requested_raw: String,
) -> Bool {
  case parse_loopback_ip_uri(requested_raw) {
    Error(_) -> False
    Ok(#(req_host, req_uri)) ->
      list.any(registered_uris, fn(reg_raw) {
        case validate(reg_raw) {
          Error(_) -> False
          Ok(_) ->
            case parse_loopback_ip_uri(reg_raw) {
              Error(_) -> False
              Ok(#(reg_host, reg_uri)) ->
                reg_host == req_host
                && reg_uri.path == req_uri.path
                && reg_uri.query == req_uri.query
            }
        }
      })
  }
}

/// An `http` URI on a loopback IP literal, with its host in a canonical form.
fn parse_loopback_ip_uri(raw: String) -> Result(#(String, Uri), Nil) {
  use parsed <- result.try(uri.parse(raw))
  case
    parsed.scheme,
    parsed.fragment,
    parsed.userinfo,
    valid_port(parsed.port),
    parsed.host
  {
    Some("http"), None, None, True, Some(host) -> {
      use ip_host <- result.map(canonical_loopback_ip(host))
      #(ip_host, parsed)
    }
    _, _, _, _, _ -> Error(Nil)
  }
}

fn is_loopback_host(host: String) -> Bool {
  case string.lowercase(host) {
    "127.0.0.1" | "[::1]" | "::1" | "localhost" -> True
    _ -> False
  }
}

fn canonical_loopback_ip(host: String) -> Result(String, Nil) {
  case string.lowercase(host) {
    "127.0.0.1" -> Ok("127.0.0.1")
    "[::1]" | "::1" -> Ok("::1")
    _ -> Error(Nil)
  }
}

fn valid_port(port: Option(Int)) -> Bool {
  case port {
    None -> True
    Some(p) -> p >= 1 && p <= 65_535
  }
}

fn contains_whitespace(s: String) -> Bool {
  s
  |> string.to_utf_codepoints
  |> list.any(fn(cp) {
    case string.utf_codepoint_to_int(cp) {
      n if n <= 0x20 || n == 0x7F -> True
      _ -> False
    }
  })
}
