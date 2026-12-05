import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import lote/auth.{type Auth}
import lote/auth/session
import lote/db/post_repo
import lote/oidc.{type Oidc}
import lote/oidc/jwt
import lote/realtime/pubsub.{type PubSub}
import lote/web/api/me_handler
import lote/web/api/posts_handler
import lote/web/auth/handler as auth_handler
import lote/web/components/timeline
import lote/web/cookie_policy
import lote/web/cors
import lote/web/csrf
import lote/web/http_rate_limit
import lote/web/mcp/handler as mcp_handler
import lote/web/oidc/authorize_handler
import lote/web/oidc/discovery_handler
import lote/web/oidc/handler as oidc_handler
import lote/web/post/view as post_view
import lote/web/sessions/handler as sessions_handler
import lote/web/settings/clients_handler
import lote/web/settings/grants_handler
import lote/web/settings/posts_handler as settings_posts_handler
import lustre/attribute
import lustre/element
import lustre/element/html
import lustre/server_component
import wisp.{type Request, type Response}

const default_cache_control = "no-store"

const static_cache_control = "public, no-cache"

pub fn handle_request(
  req: Request,
  auth_ctx: Auth,
  post_pubsub: PubSub(timeline.PostEvent),
) -> Response {
  handle_request_with_ip(req, auth_ctx, post_pubsub, "127.0.0.1")
}

pub fn handle_request_with_ip(
  req: Request,
  auth_ctx: Auth,
  post_pubsub: PubSub(timeline.PostEvent),
  client_ip: String,
) -> Response {
  handle_request_with_oidc(
    req,
    auth_ctx,
    oidc.from_auth(auth_ctx),
    post_pubsub,
    client_ip,
  )
}

pub fn handle_request_with_oidc(
  req: Request,
  auth_ctx: Auth,
  oidc_ctx: Oidc,
  post_pubsub: PubSub(timeline.PostEvent),
  client_ip: String,
) -> Response {
  use req <- middleware(req, oidc_ctx.issuer)

  case
    req.method,
    strip_issuer_oidc_prefix(wisp.path_segments(req), oidc_ctx.issuer)
  {
    _, [] -> {
      let #(csrf_token, should_set_cookie) =
        csrf.ensure_token(req, auth_ctx.secret_key_base)
      wisp.html_response(index_html(), 200)
      |> csrf.attach_cookie(
        req,
        csrf_token,
        auth_ctx.secret_key_base,
        should_set_cookie,
      )
    }
    http.Get, ["posts", id] ->
      case post_repo.find_by_id(auth_ctx.db, id) {
        Ok(Some(post)) -> {
          let current_user =
            session.current_user(req, auth_ctx.db, auth_ctx.secret_key_base)
          case current_user {
            Some(u) if u.id == post.user_id -> {
              let #(csrf_token, should_set_cookie) =
                csrf.ensure_token(req, auth_ctx.secret_key_base)
              post_view.show_page(post, Some(csrf_token))
              |> csrf.attach_cookie(
                req,
                csrf_token,
                auth_ctx.secret_key_base,
                should_set_cookie,
              )
            }
            _ -> post_view.show_page(post, None)
          }
        }
        Ok(None) -> wisp.not_found()
        Error(_) -> wisp.internal_server_error()
      }
    _, ["posts", _] -> wisp.method_not_allowed([http.Get, http.Head])
    http.Post, ["posts", id, "delete"] -> {
      use form <- wisp.require_form(req)
      use _token <- csrf.require_form_token(
        req,
        form.values,
        auth_ctx.secret_key_base,
      )
      case session.current_user(req, auth_ctx.db, auth_ctx.secret_key_base) {
        None -> wisp.response(401)
        Some(auth_user) -> {
          use <- http_rate_limit.require_user_write(
            auth_ctx.rate_limiter,
            auth_user.id,
          )
          case post_repo.delete(auth_ctx.db, id, auth_user.id) {
            Ok(True) -> {
              pubsub.publish(
                post_pubsub,
                timeline.Deleted(string.lowercase(id)),
              )
              wisp.redirect(to: "/")
            }
            Ok(False) -> wisp.not_found()
            Error(_) -> wisp.internal_server_error()
          }
        }
      }
    }
    _, ["posts", _, "delete"] -> wisp.method_not_allowed([http.Post])
    _, ["sessions", ..rest] ->
      sessions_handler.handle_request(req, rest, auth_ctx)
    _, ["settings", "clients", ..rest] ->
      clients_handler.handle_request(req, rest, auth_ctx, oidc_ctx)
    _, ["settings", "grants", ..rest] ->
      grants_handler.handle_request(req, rest, auth_ctx, oidc_ctx)
    _, ["settings", "posts", ..rest] ->
      settings_posts_handler.handle_request(req, rest, auth_ctx)
    _, ["auth", ..rest] ->
      auth_handler.handle_request(req, rest, auth_ctx, client_ip)
    _, [".well-known", ..rest] ->
      discovery_handler.handle_well_known(
        req,
        rest,
        oidc_ctx.issuer,
        jwt.jwks_json(oidc_ctx.keyring),
      )
    _, ["oidc", "authorize"] ->
      authorize_handler.handle_request_with_ip(
        req,
        auth_ctx,
        oidc_ctx,
        client_ip,
      )
    _, ["oidc", ..rest] ->
      oidc_handler.handle_request(req, rest, oidc_ctx, client_ip)
    _, ["mcp", ..rest] ->
      mcp_handler.handle_request(req, rest, oidc_ctx, post_pubsub)
    _, ["api", "v1", "me", ..rest] ->
      me_handler.handle_request(req, rest, oidc_ctx)
    _, ["api", "v1", "posts", ..rest] ->
      posts_handler.handle_request(req, rest, oidc_ctx, post_pubsub)
    _, ["api", ..] -> posts_handler.json_error(404, "not_found")
    _, ["health"] -> wisp.response(200) |> wisp.string_body("ok")
    _, _ -> wisp.not_found()
  }
}

fn index_html() -> String {
  html.html([attribute.lang("ja"), attribute.class("bg-white")], [
    html.head([], [
      html.meta([attribute.charset("utf-8")]),
      html.meta([
        attribute.name("viewport"),
        attribute.content("width=device-width, initial-scale=1"),
      ]),
      html.title([], "lote"),
      html.link([
        attribute.rel("stylesheet"),
        attribute.href("/static/app.css"),
      ]),
      server_component.script(),
      html.script(
        [attribute.type_("module"), attribute.src("/static/lote-time.js")],
        "",
      ),
      html.script(
        [attribute.type_("module"), attribute.src("/static/lote-sentinel.js")],
        "",
      ),
      html.script(
        [attribute.type_("module"), attribute.src("/static/lote-composer.js")],
        "",
      ),
    ]),
    html.body([attribute.class("min-h-screen bg-white text-neutral-950")], [
      server_component.element([server_component.route("/ws")], []),
    ]),
  ])
  |> element.to_document_string
}

fn middleware(
  req: Request,
  issuer: String,
  handle_request: fn(Request) -> Response,
) -> Response {
  let req = wisp.method_override(req)
  use <- wisp.log_request(req)
  {
    use <- wisp.rescue_crashes
    use req <- wisp.handle_head(req)
    use req <- apply_origin_or_strip_cookies(req, issuer)

    let static_dir = case wisp.priv_directory("lote") {
      Ok(priv) -> priv <> "/static"
      Error(_) -> "priv/static"
    }
    serve_static_with_cache(req, static_dir, fn() {
      handle_request(req)
      |> ensure_header("cache-control", default_cache_control)
      |> ensure_header("x-frame-options", "DENY")
      |> ensure_header("referrer-policy", "same-origin")
    })
  }
  |> ensure_header("cache-control", default_cache_control)
  // Applied outside the static/handler split so static assets, JSON API
  // responses (which echo user-authored post bodies) and rescued crashes all
  // opt out of MIME sniffing.
  |> ensure_header("x-content-type-options", "nosniff")
  |> apply_hsts(req)
}

/// Two years, without `includeSubDomains` / `preload` so sibling hosts on the
/// same domain are unaffected.
pub const hsts_header_value = "max-age=63072000"

/// Send HSTS only when the request actually arrived over HTTPS (directly, or
/// via a trusted proxy's `X-Forwarded-Proto`) on a non-loopback host, so plain
/// HTTP local development is never pinned to HTTPS.
fn apply_hsts(resp: Response, req: Request) -> Response {
  case should_send_hsts(req) {
    True -> ensure_header(resp, "strict-transport-security", hsts_header_value)
    False -> resp
  }
}

pub fn should_send_hsts(req: request.Request(body)) -> Bool {
  req.scheme == http.Https
  && !cookie_policy.is_loopback_host(cookie_policy.request_host_name(req))
}

fn apply_origin_or_strip_cookies(
  req: Request,
  issuer: String,
  next: fn(Request) -> Response,
) -> Response {
  let segments = strip_issuer_oidc_prefix(wisp.path_segments(req), issuer)
  case is_cookieless_route(segments) {
    True -> {
      let headers =
        list.filter(req.headers, fn(h) { string.lowercase(h.0) != "cookie" })
      let stripped_req = request.Request(..req, headers:)
      let is_head =
        request.get_header(stripped_req, "x-original-method") == Ok("HEAD")
      case stripped_req.method, is_head, segments {
        http.Options, False, ["api", ..] ->
          case
            cors.preflight_response(
              cors.inspect_origin(stripped_req),
              "GET, HEAD, POST, DELETE, OPTIONS",
              "authorization, content-type",
            )
          {
            Ok(preflight) -> preflight
            Error(Nil) -> posts_handler.json_error(403, "invalid_origin")
          }
        _, _, _ -> next(stripped_req)
      }
    }
    False -> wisp.csrf_known_header_protection(req, next)
  }
}

fn strip_issuer_oidc_prefix(
  segments: List(String),
  issuer: String,
) -> List(String) {
  let prefix = discovery_handler.issuer_path_segments(issuer)
  case prefix {
    [] -> segments
    _ -> {
      let prefix_len = list.length(prefix)
      case list.take(segments, prefix_len) == prefix {
        False -> segments
        True ->
          case list.drop(segments, prefix_len) {
            [".well-known", ..] as rest
            | ["oidc", ..] as rest
            | ["mcp", ..] as rest -> rest
            _ -> segments
          }
      }
    }
  }
}

fn is_cookieless_route(segments: List(String)) -> Bool {
  case segments {
    [".well-known", ..]
    | ["oidc", "token"]
    | ["oidc", "revoke"]
    | ["oidc", "introspect"]
    | ["oidc", "userinfo"]
    | ["mcp", ..]
    | ["api", ..] -> True
    _ -> False
  }
}

fn serve_static_with_cache(
  req: Request,
  static_dir: String,
  next: fn() -> Response,
) -> Response {
  let resp = wisp.serve_static(req, under: "/static", from: static_dir, next:)
  case resp.status {
    200 | 206 | 304 ->
      ensure_header(resp, "cache-control", static_cache_control)
    _ -> resp
  }
}

fn ensure_header(resp: Response, name: String, value: String) -> Response {
  case response.get_header(resp, name) {
    Ok(_) -> resp
    Error(_) -> response.set_header(resp, name, value)
  }
}
