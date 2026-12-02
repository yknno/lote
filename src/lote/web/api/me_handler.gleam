import gleam/http
import gleam/http/response
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import lote/oidc.{type Oidc, type Principal}
import lote/oidc/scope
import lote/web/oidc/bearer
import wisp

pub fn handle_request(
  req: wisp.Request,
  segments: List(String),
  oidc_ctx: Oidc,
) -> wisp.Response {
  case req.method, segments {
    http.Get, [] -> handle_show(req, oidc_ctx)
    _, [] -> json_method_not_allowed([http.Get, http.Head])
    _, _ -> json_error(404, "not_found")
  }
}

fn handle_show(req: wisp.Request, oidc_ctx: Oidc) -> wisp.Response {
  use principal <- bearer.authenticate(req, oidc_ctx)
  case has_any_identity_or_resource_scope(principal) {
    False ->
      bearer.require_scope(principal, scope.PostsRead, fn() {
        wisp.internal_server_error()
      })
    True ->
      bearer.enforce_rate_limit(
        oidc_ctx.rate_limiter,
        principal,
        bearer.Read,
        fn() {
          encode_identity(principal)
          |> json.to_string
          |> wisp.json_response(200)
        },
      )
  }
}

fn has_any_identity_or_resource_scope(principal: Principal) -> Bool {
  oidc.has_scope(principal, scope.OpenId)
  || can_disclose_display_name(principal)
}

fn can_disclose_display_name(principal: Principal) -> Bool {
  oidc.has_scope(principal, scope.Profile)
  || oidc.has_scope(principal, scope.PostsRead)
  || oidc.has_scope(principal, scope.PostsWrite)
  || oidc.has_scope(principal, scope.PostsDelete)
}

fn encode_identity(principal: Principal) -> json.Json {
  let name = case can_disclose_display_name(principal) {
    True -> Some(principal.user.name)
    False -> None
  }

  json.object([
    #(
      "user",
      json.object([
        #("sub", json.string(principal.sub)),
        #("name", json.nullable(name, json.string)),
      ]),
    ),
    #("client_id", json.string(principal.client_id)),
    #(
      "scopes",
      json.array(scope.to_sorted_strings(principal.scopes), json.string),
    ),
  ])
}

fn json_method_not_allowed(methods: List(http.Method)) -> wisp.Response {
  let allowed =
    methods
    |> list.map(http.method_to_string)
    |> list.sort(string.compare)
    |> string.join(", ")
    |> string.uppercase

  json_error(405, "method_not_allowed")
  |> response.set_header("allow", allowed)
}

fn json_error(status: Int, code: String) -> wisp.Response {
  json.object([#("error", json.string(code))])
  |> json.to_string
  |> wisp.json_response(status)
}
