import gleam/http/response
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import gleam/uri
import lote/oidc.{type Principal}
import lote/oidc/client
import lote/web/cookie_policy
import lote/web/origin
import wisp

pub const exposed_api_headers =
  "www-authenticate, retry-after, ratelimit-limit, ratelimit-remaining, location"

pub type OriginCheck {
  NoOrigin
  SameOrigin(raw_origin: String)
  ExternalSecureOrigin(
    raw_origin: String,
    scheme: String,
    host: String,
    port: Option(Int),
  )
  RejectedOrigin
}

/// Inspects the incoming `Origin` header for cookieless OAuth / API / MCP
/// routes while defending against `Origin: null`, duplicate `Origin` headers,
/// and plain-HTTP non-loopback origins (including DNS-rebinding origins).
pub fn inspect_origin(req: wisp.Request) -> OriginCheck {
  let origins =
    list.filter_map(req.headers, fn(h) {
      case string.lowercase(h.0) == "origin" {
        True -> Ok(h.1)
        False -> Error(Nil)
      }
    })

  case origins {
    [] -> NoOrigin
    [_, _, ..] -> RejectedOrigin
    [raw] ->
      case origin.verify_same_origin(req) {
        True -> SameOrigin(raw)
        False -> parse_external_secure_origin(raw)
      }
  }
}

/// Checks whether a cross-origin browser request from `ext` is permitted for a
/// client with the given `kind`, `application_type`, and `redirect_uris`.
///
/// Only `PublicApp` and `Cimd` clients may be used from cross-origin browsers,
/// and only when `Origin` matches one of the client's registered
/// `redirect_uris` origins (including RFC 8252 §7.3 loopback IP port-wildcard
/// matching for `Native` clients). `SubordinateBot` and `ConfidentialApp`
/// credentials/tokens are never permitted cross-origin.
pub fn client_allows_external_origin(
  kind: client.Kind,
  application_type: client.ApplicationType,
  redirect_uris: List(String),
  origin_check: OriginCheck,
) -> Bool {
  case origin_check {
    NoOrigin | SameOrigin(_) -> True
    RejectedOrigin -> False
    ExternalSecureOrigin(_, req_scheme, req_host, req_port) ->
      case kind {
        client.SubordinateBot | client.ConfidentialApp -> False
        client.PublicApp | client.Cimd ->
          list.any(redirect_uris, fn(reg_raw) {
            redirect_uri_matches_origin(
              reg_raw,
              application_type,
              req_scheme,
              req_host,
              req_port,
            )
          })
      }
  }
}

pub fn principal_allows_origin(
  principal: Principal,
  origin_check: OriginCheck,
) -> Bool {
  client_allows_external_origin(
    principal.client_kind,
    principal.client_application_type,
    principal.client_redirect_uris,
    origin_check,
  )
}

pub fn attach_cors_headers(
  resp: wisp.Response,
  origin_check: OriginCheck,
  expose_headers: Option(String),
) -> wisp.Response {
  case origin_check {
    NoOrigin | RejectedOrigin -> resp
    SameOrigin(raw_origin) | ExternalSecureOrigin(raw_origin:, ..) -> {
      let resp =
        resp
        |> response.set_header("access-control-allow-origin", raw_origin)
        |> ensure_vary_origin
      case expose_headers {
        Some(exposed) if exposed != "" ->
          response.set_header(resp, "access-control-expose-headers", exposed)
        _ -> resp
      }
    }
  }
}

pub fn preflight_response(
  origin_check: OriginCheck,
  allowed_methods: String,
  allowed_headers: String,
) -> Result(wisp.Response, Nil) {
  case origin_check {
    RejectedOrigin -> Error(Nil)
    NoOrigin ->
      wisp.response(204)
      |> response.set_header("allow", allowed_methods)
      |> Ok
    SameOrigin(raw_origin) | ExternalSecureOrigin(raw_origin:, ..) ->
      wisp.response(204)
      |> response.set_header("access-control-allow-origin", raw_origin)
      |> ensure_vary_origin
      |> response.set_header("access-control-allow-methods", allowed_methods)
      |> response.set_header("access-control-allow-headers", allowed_headers)
      |> response.set_header("access-control-max-age", "86400")
      |> Ok
  }
}

fn parse_external_secure_origin(raw: String) -> OriginCheck {
  case raw != "" && raw != "null" && string.trim(raw) == raw {
    False -> RejectedOrigin
    True ->
      case uri.parse(raw) {
        Ok(uri.Uri(
          scheme: Some(raw_scheme),
          userinfo: None,
          host: Some(raw_host),
          port: raw_port,
          path: "",
          query: None,
          fragment: None,
        )) -> {
          let scheme = string.lowercase(raw_scheme)
          let host = canonical_host(raw_host)
          case host != "" && is_valid_port(raw_port) {
            False -> RejectedOrigin
            True ->
              case scheme, cookie_policy.is_loopback_host(raw_host) {
                "https", _ ->
                  ExternalSecureOrigin(
                    raw_origin: raw,
                    scheme: "https",
                    host:,
                    port: normalize_port("https", raw_port),
                  )
                "http", True ->
                  ExternalSecureOrigin(
                    raw_origin: raw,
                    scheme: "http",
                    host:,
                    port: normalize_port("http", raw_port),
                  )
                _, _ -> RejectedOrigin
              }
          }
        }
        _ -> RejectedOrigin
      }
  }
}

fn redirect_uri_matches_origin(
  reg_raw: String,
  application_type: client.ApplicationType,
  req_scheme: String,
  req_host: String,
  req_port: Option(Int),
) -> Bool {
  case uri.parse(reg_raw) {
    Ok(uri.Uri(
      scheme: Some(raw_scheme),
      userinfo: None,
      host: Some(raw_host),
      port: raw_port,
      fragment: None,
      ..,
    )) -> {
      let reg_scheme = string.lowercase(raw_scheme)
      let reg_host = canonical_host(raw_host)
      let reg_port = normalize_port(reg_scheme, raw_port)

      case
        reg_scheme == req_scheme && reg_host == req_host && reg_port == req_port
      {
        True -> True
        False ->
          case application_type {
            client.Web -> False
            client.Native ->
              reg_scheme == "http"
              && req_scheme == "http"
              && is_loopback_ip(req_host)
              && reg_host == req_host
          }
      }
    }
    _ -> False
  }
}

fn canonical_host(raw_host: String) -> String {
  let lowered = string.lowercase(raw_host)
  case string.starts_with(lowered, "[") && string.ends_with(lowered, "]") {
    True ->
      string.slice(lowered, at_index: 1, length: string.length(lowered) - 2)
    False -> lowered
  }
}

fn is_loopback_ip(host: String) -> Bool {
  case host {
    "127.0.0.1" | "::1" -> True
    _ -> False
  }
}

fn is_valid_port(port: Option(Int)) -> Bool {
  case port {
    None -> True
    Some(p) -> p >= 1 && p <= 65_535
  }
}

fn normalize_port(scheme: String, port: Option(Int)) -> Option(Int) {
  case scheme, port {
    "http", Some(80) -> None
    "https", Some(443) -> None
    _, Some(p) -> {
      let _ = int.to_string(p)
      Some(p)
    }
    _, None -> None
  }
}

fn ensure_vary_origin(resp: wisp.Response) -> wisp.Response {
  case response.get_header(resp, "vary") {
    Error(_) -> response.set_header(resp, "vary", "Origin")
    Ok(existing) -> {
      let parts =
        string.split(existing, ",")
        |> list.map(fn(s) { string.lowercase(string.trim(s)) })
      case list.contains(parts, "origin") || list.contains(parts, "*") {
        True -> resp
        False -> response.set_header(resp, "vary", existing <> ", Origin")
      }
    }
  }
}
