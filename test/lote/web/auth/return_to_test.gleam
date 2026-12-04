import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import gleam/uri
import lote/web/auth/return_to

/// `raw` as `sanitize` keeps it, or `None` when it is dropped.
fn kept(raw: String) -> Option(String) {
  return_to.sanitize(Some(raw)) |> option.map(return_to.to_string)
}

pub fn keeps_paths_on_this_site_unchanged_test() {
  assert return_to.sanitize(None) == None
  list.each(
    [
      "/",
      "/?",
      "/posts/123",
      "/oidc/authorize?client_id=cli_123&state=a%2Bb",
      // Another site's URL is only data inside the query string
      "/settings/clients?next=https://evil.example/",
      "/" <> string.repeat("a", return_to.max_bytes - 1),
    ],
    fn(path) {
      assert kept(path) == Some(path)
    },
  )
}

pub fn drops_urls_that_could_leave_this_site_test() {
  list.each(
    [
      "https://evil.example/cb",
      "javascript:alert(1)",
      // Network-path references (RFC 3986 §4.2)
      "//evil.example/cb",
      // Browsers read `\` as `/`, and drop tabs, newlines and leading spaces,
      // which would turn each of these into `//evil.example`
      "/\\evil.example",
      "/\t/evil.example",
      "/\n/evil.example",
      " //evil.example",
      // `\` is refused anywhere, not only right after the first `/`
      "/foo\\bar",
    ],
    fn(raw) {
      assert kept(raw) == None
    },
  )
}

pub fn drops_empty_oversized_and_malformed_values_test() {
  list.each(
    [
      "",
      "/oidc/authorize#frag",
      "/oidc/authorize\r\nSet-Cookie: bad",
      "/oidc/authorize with space",
      "/oidc/authorize\u{7F}",
      "/" <> string.repeat("a", return_to.max_bytes),
    ],
    fn(raw) {
      assert kept(raw) == None
    },
  )
}

pub fn drops_the_login_and_logout_endpoints_test() {
  list.each(
    [
      "/auth/login",
      "/auth/login?return_to=%2F",
      "/auth/password/login",
      "/auth/logout",
      // The same endpoints with empty or dot segments
      "/auth//login",
      "/auth/login/",
      "/auth/./logout",
      "/posts/../auth/login",
    ],
    fn(raw) {
      assert kept(raw) == None
    },
  )
}

pub fn login_redirect_path_carries_the_path_through_the_query_string_test() {
  list.each(
    [
      "/",
      "/posts/123",
      // A query string reads `+` back as a space unless it is encoded, and
      // an encoded `%2B` must come back as it was
      "/oidc/authorize?client_id=cli_123&state=a+b%2Bc&scope=posts:read",
    ],
    fn(path) {
      let assert Some(target) = return_to.sanitize(Some(path))
      let assert Ok(#("/auth/login", query)) =
        string.split_once(return_to.login_redirect_path(target), "?")
      assert uri.parse_query(query) == Ok([#("return_to", path)])
    },
  )
}
