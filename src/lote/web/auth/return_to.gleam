//// Where to send the browser once it has logged in.
////
//// The destination travels through the login page as a `return_to`
//// parameter that anyone can set, so it is only kept when it is a path on
//// this site. A `ReturnTo` can only be made by `sanitize`: code that holds
//// one does not check it again, and an unchecked string cannot reach the
//// login form or the redirect after login by mistake.

import gleam/bit_array
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import gleam/uri

/// A path on this site that is safe to redirect to after login.
pub opaque type ReturnTo {
  ReturnTo(path: String)
}

/// The longest `return_to` that is kept, in bytes.
pub const max_bytes = 2048

/// Keeps `raw` when it is safe to redirect to after login, and drops it
/// otherwise. `raw` is kept only when it is:
///
/// - a path of at most `max_bytes` bytes that starts with a single `/`.
///   `//host/...` is a network-path reference to another site (RFC 3986
///   §4.2), and a scheme or authority would leave this site as well.
/// - free of `\`, ASCII whitespace and control characters. Browsers read `\`
///   as `/` and drop tabs and newlines from URLs, which would turn `/\host`
///   or `/<TAB>/host` into `//host`.
/// - without a fragment.
/// - not the login or logout endpoint itself, which would bring the browser
///   straight back to the login form.
pub fn sanitize(raw: Option(String)) -> Option(ReturnTo) {
  case raw {
    None -> None
    Some(s) ->
      case is_safe_relative_url(s) {
        True -> Some(ReturnTo(s))
        False -> None
      }
  }
}

/// The path, exactly as it was given.
pub fn to_string(return_to: ReturnTo) -> String {
  return_to.path
}

/// The login page, set up to come back to `return_to` afterwards.
pub fn login_redirect_path(return_to: ReturnTo) -> String {
  // Percent-encoding leaves `+` alone, but a query string reads it back as a
  // space, so it is encoded too.
  "/auth/login?return_to="
  <> string.replace(uri.percent_encode(return_to.path), each: "+", with: "%2B")
}

fn is_safe_relative_url(s: String) -> Bool {
  case
    s != ""
    && bit_array.byte_size(<<s:utf8>>) <= max_bytes
    && string.starts_with(s, "/")
    && !string.starts_with(s, "//")
    && !string.starts_with(s, "/\\")
    && !string.contains(s, "\\")
    && !has_control_or_ascii_whitespace(s)
  {
    False -> False
    True ->
      case uri.parse(s) {
        Error(_) -> False
        Ok(parsed) ->
          parsed.scheme == None
          && parsed.host == None
          && parsed.userinfo == None
          && parsed.port == None
          && parsed.fragment == None
          && string.starts_with(parsed.path, "/")
          && !string.starts_with(parsed.path, "//")
          && !is_auth_self_loop(parsed.path)
      }
  }
}

fn has_control_or_ascii_whitespace(s: String) -> Bool {
  s
  |> string.to_utf_codepoints
  |> list.any(fn(cp) {
    case string.utf_codepoint_to_int(cp) {
      byte if byte <= 0x20 || byte == 0x7F -> True
      _ -> False
    }
  })
}

fn is_auth_self_loop(path: String) -> Bool {
  case path {
    "/auth/login" | "/auth/password/login" | "/auth/logout" -> True
    _ ->
      case uri.path_segments(path) {
        ["auth", "login"]
        | ["auth", "password", "login"]
        | ["auth", "logout"] -> True
        _ -> False
      }
  }
}
