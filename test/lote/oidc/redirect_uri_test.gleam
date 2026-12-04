import gleam/list
import gleam/option.{None}
import gleam/result
import gleam/set
import gleam/string
import gleam/time/timestamp
import lote/oidc/client
import lote/oidc/redirect_uri

fn client_of(
  application_type: client.ApplicationType,
  redirect_uris: List(String),
) -> client.Client {
  client.Client(
    id: 1,
    client_id: "cli_00000000000000000000000000000000",
    owner_user_id: None,
    kind: client.PublicApp,
    visibility: client.Public,
    application_type:,
    name: "Redirect URI Test",
    redirect_uris:,
    allowed_scopes: set.new(),
    created_at: timestamp.from_unix_seconds(0),
  )
}

fn is_valid(raw: String) -> Bool {
  redirect_uri.validate(raw) |> result.is_ok
}

fn web_app_matches(registered: List(String), requested: String) -> Bool {
  redirect_uri.matches_exactly(registered, requested)
}

fn native_app_matches(registered: List(String), requested: String) -> Bool {
  redirect_uri.matches_for_native_app(registered, requested)
}

// Registration: RFC 6749 §3.1.2, RFC 8252 §7.3 / §8.3

pub fn accepts_https_and_loopback_http_uris_test() {
  list.each(
    [
      "https://app.example.com/callback",
      "https://app.example.com",
      // A query is allowed and kept as registered (RFC 6749 §3.1.2)
      "https://app.example.com/cb?tenant=1",
      "https://app.example.com:8443/cb",
      "https://app.example.com:65535/cb",
      "https://192.0.2.1/cb",
      // Plain http only on the loopback interface (RFC 8252 §7.3, §8.3)
      "http://127.0.0.1/cb",
      "http://127.0.0.1:8080/cb",
      "http://[::1]:9000/cb",
      "http://localhost:3000/cb",
      "https://app.example.com/"
        <> string.repeat("a", redirect_uri.max_bytes - 24),
    ],
    fn(uri) {
      assert redirect_uri.validate(uri) == Ok(uri)
    },
  )
}

pub fn rejects_uris_that_are_not_absolute_https_or_loopback_http_test() {
  list.each(
    [
      "",
      "/cb",
      "app.example.com/cb",
      "https:///cb",
      // Plain http elsewhere would expose the code on the network
      "http://app.example.com/cb",
      "http://192.168.0.1/cb",
      "http://127.0.0.1.evil.example/cb",
      "http://localhost.evil.example/cb",
      // Private-use URI schemes (RFC 8252 §7.1) are not supported
      "com.example.app:/oauth2redirect",
      "customscheme://callback",
      "ftp://app.example.com/cb",
    ],
    fn(uri) {
      assert !is_valid(uri)
    },
  )
}

pub fn rejects_fragments_userinfo_whitespace_bad_ports_and_long_uris_test() {
  let too_long =
    "https://app.example.com/"
    <> string.repeat("a", redirect_uri.max_bytes - 23)
  list.each(
    [
      // No fragment (RFC 6749 §3.1.2), not even an empty one
      "https://app.example.com/cb#frag",
      "https://app.example.com/cb#",
      "https://user:pass@app.example.com/cb",
      " https://app.example.com/cb ",
      "https://app.example.com/c\tb",
      "https://app.example.com:0/cb",
      "https://app.example.com:65536/cb",
      too_long,
    ],
    fn(uri) {
      assert !is_valid(uri)
    },
  )
  // and an over-long URI is reported as such
  assert redirect_uri.validate(too_long)
    == Error("Redirect URI must be at most 2048 bytes")
}

// Matching: exact string comparison (RFC 9700 §2.1), except for the port
// of a native app's loopback IP literal (RFC 8252 §7.3)

pub fn web_apps_need_an_exact_string_match_test() {
  let registered = ["https://app.example.com/cb", "http://127.0.0.1:8080/cb"]
  assert web_app_matches(registered, "https://app.example.com/cb")
  assert web_app_matches(registered, "http://127.0.0.1:8080/cb")

  // Equivalent URIs that are spelled differently do not match
  list.each(
    [
      "http://127.0.0.1:9999/cb",
      "http://127.0.0.1/cb",
      "https://app.example.com:443/cb",
      "https://APP.example.com/cb",
      "https://app.example.com/%63b",
      "https://app.example.com/cb/",
      "https://app.example.com/cb?extra=1",
    ],
    fn(requested) {
      assert !web_app_matches(registered, requested)
    },
  )
}

pub fn native_apps_may_use_any_port_on_a_loopback_ip_literal_test() {
  let registered = ["http://127.0.0.1/cb", "http://[::1]:8080/cb"]
  list.each(
    [
      "http://127.0.0.1/cb",
      "http://127.0.0.1:54321/cb",
      "http://[::1]:8080/cb",
      "http://[::1]:1/cb",
      "http://[::1]/cb",
    ],
    fn(requested) {
      assert native_app_matches(registered, requested)
    },
  )

  // Everything but the port must still match exactly, and IPv4 and IPv6 are
  // different hosts
  list.each(
    [
      "http://127.0.0.1:54321/CB",
      "http://127.0.0.1:54321/cb/",
      "http://127.0.0.1:54321/cb?extra=1",
      "http://127.0.0.1:54321/other",
      "http://[::1]:54321/cb2",
      // Only a valid port: 1-65535
      "http://127.0.0.1:0/cb",
    ],
    fn(requested) {
      assert !native_app_matches(registered, requested)
    },
  )
  assert !native_app_matches(["http://127.0.0.1/cb"], "http://[::1]:5000/cb")
  assert !native_app_matches(["http://[::1]/cb"], "http://127.0.0.1:5000/cb")
}

pub fn native_apps_need_an_exact_match_for_localhost_and_https_test() {
  // localhost is not a loopback IP literal (RFC 8252 §8.3), so its port is
  // compared like the rest of the URI
  let registered = [
    "http://localhost:3000/cb",
    "http://127.0.0.1/cb",
    "https://app.example.com/cb",
  ]
  assert native_app_matches(registered, "http://localhost:3000/cb")
  assert !native_app_matches(registered, "http://localhost:4444/cb")
  assert !native_app_matches(registered, "http://localhost:5000/cb")
  assert native_app_matches(registered, "https://app.example.com/cb")
  assert !native_app_matches(registered, "https://app.example.com:8443/cb")
  assert !native_app_matches(registered, "https://127.0.0.1:5000/cb")
}

pub fn invalid_uris_never_match_test() {
  // A requested URI that could not be registered does not match, even when it
  // is spelled exactly like a stored one
  assert !web_app_matches(
    ["http://app.example.com/cb"],
    "http://app.example.com/cb",
  )
  assert !native_app_matches(
    ["http://127.0.0.1/cb#frag"],
    "http://127.0.0.1/cb#frag",
  )
  // and an invalid stored URI does not lend its host to the loopback rule
  assert !native_app_matches(
    ["http://127.0.0.1/cb#frag"],
    "http://127.0.0.1:5000/cb",
  )
  assert !native_app_matches(["http://127.0.0.1/cb"], "http://127.0.0.1/cb#x")

  // The length limit applies to the requested URI too, even when only its
  // port differs from a registered loopback URI
  let long_path =
    string.repeat(
      "a",
      redirect_uri.max_bytes - string.length("http://127.0.0.1/"),
    )
  let longest = "http://127.0.0.1/" <> long_path
  assert native_app_matches([longest], longest)
  assert !native_app_matches([longest], "http://127.0.0.1:5000/" <> long_path)
}

pub fn clients_match_under_the_rule_for_their_application_type_test() {
  let registered = ["http://127.0.0.1/cb"]
  let native_app = client_of(client.Native, registered)
  let web_app = client_of(client.Web, registered)
  assert client.matches_redirect_uri(native_app, "http://127.0.0.1:54321/cb")
  assert !client.matches_redirect_uri(web_app, "http://127.0.0.1:54321/cb")
  assert client.matches_redirect_uri(web_app, "http://127.0.0.1/cb")
}
