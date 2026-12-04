import gleam/http
import gleam/http/response
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/set
import gleam/string
import gleam/uri
import lote/auth.{Auth, Password}
import lote/auth/session
import lote/auth/user.{type AuthUser}
import lote/oidc
import lote/oidc/client.{type Client}
import lote/oidc/grant
import lote/oidc/pkce
import lote/oidc/scope
import lote/rate_limit
import lote/realtime/pubsub
import lote/test_helper
import lote/web/csrf
import lote/web/router
import pog
import wisp
import wisp/simulate

const secret = "authorize_decision_secret_key_base_0123456789abcdefghijklmn"

const issuer = "https://lote.example"

const app_name = "Decision App"

const redirect_uri = "https://decision.example/callback"

const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

/// What the authorization endpoint did with a request.
type Outcome {
  /// Rendered the consent screen.
  ConsentPage
  /// Sent the browser to the login page to come back afterwards.
  LoginPage
  /// Sent the browser back to the client with an authorization code.
  Code
  /// Sent the browser back to the client with an `error`.
  ClientError(String)
  /// Answered without involving the client (an error page, 401, 403, ...).
  Status(Int)
}

fn outcome(resp: wisp.Response) -> Outcome {
  case resp.status, response.get_header(resp, "location") {
    200, _ ->
      case string.contains(simulate.read_body(resp), app_name) {
        True -> ConsentPage
        False -> Status(200)
      }
    303, Ok("/auth/login?return_to=" <> _) -> LoginPage
    303, Ok(location) ->
      case string.split_once(location, redirect_uri <> "?") {
        Ok(#("", raw_query)) -> {
          let assert Ok(query) = uri.parse_query(raw_query)
          assert list.key_find(query, "iss") == Ok(issuer)
          assert list.key_find(query, "state") == Ok("st")
          case list.key_find(query, "error"), list.key_find(query, "code") {
            Ok(error), _ -> ClientError(error)
            Error(_), Ok(_) -> Code
            Error(_), Error(_) -> Status(303)
          }
        }
        _ -> Status(303)
      }
    status, _ -> Status(status)
  }
}

fn dispatcher(tx: pog.Connection) -> fn(wisp.Request) -> wisp.Response {
  let assert Ok(session_revocations) = pubsub.start()
  let assert Ok(grant_revocations) = pubsub.start()
  let assert Ok(post_pubsub) = pubsub.start()
  let limiter = rate_limit.disabled()
  let auth_ctx =
    Auth(
      db: tx,
      secret_key_base: secret,
      methods: [Password],
      session_revocations:,
      rate_limiter: limiter,
    )
  let oidc_ctx = oidc.new(tx, issuer, grant_revocations, limiter)
  fn(req) {
    router.handle_request_with_oidc(
      req,
      auth_ctx,
      oidc_ctx,
      post_pubsub,
      "198.51.100.7",
    )
  }
}

fn create_app(tx: pog.Connection, owner: AuthUser) -> Client {
  let assert Ok(#(app, _)) =
    client.create_app(
      tx,
      owner.id,
      app_name,
      True,
      client.Public,
      client.Web,
      [redirect_uri],
      set.from_list([scope.PostsRead, scope.PostsWrite]),
    )
  app
}

fn authorize_params(
  app: Client,
  scopes: String,
  extra: List(#(String, String)),
) -> List(#(String, String)) {
  [
    #("client_id", app.client_id),
    #("redirect_uri", redirect_uri),
    #("response_type", "code"),
    #("scope", scopes),
    #("code_challenge", pkce.s256_challenge(verifier)),
    #("code_challenge_method", pkce.s256_method),
    #("state", "st"),
    ..extra
  ]
}

/// A browser holding a CSRF cookie, and a session cookie when `signed_in` is
/// given. Returns GET and form-POST builders for /oidc/authorize from that
/// browser, and the CSRF token its pages would embed.
fn browser(
  tx: pog.Connection,
  signed_in: Option(AuthUser),
) -> #(
  fn(List(#(String, String))) -> wisp.Request,
  fn(List(#(String, String))) -> wisp.Request,
  String,
) {
  let first_req = simulate.browser_request(http.Get, "/")
  let first_resp = case signed_in {
    Some(signed_in_user) -> {
      let assert Ok(resp) =
        session.create(wisp.ok(), first_req, tx, secret, signed_in_user)
      resp
    }
    None -> wisp.ok()
  }
  let page_req =
    simulate.browser_request(http.Get, "/")
    |> simulate.session(first_req, first_resp)
  let #(token, should_set) = csrf.ensure_token(page_req, secret)
  let page_resp =
    wisp.ok() |> csrf.attach_cookie(page_req, token, secret, should_set)

  let get = fn(params) {
    simulate.browser_request(
      http.Get,
      "/oidc/authorize?" <> uri.query_to_string(params),
    )
    |> simulate.session(page_req, page_resp)
  }
  let post = fn(form) {
    simulate.browser_request(http.Post, "/oidc/authorize")
    |> simulate.session(page_req, page_resp)
    |> simulate.form_body(form)
  }
  #(get, post, token)
}

pub fn authorize_get_decides_by_prompt_and_existing_consent_test() {
  use tx <- test_helper.with_db
  let dispatch = dispatcher(tx)
  let assert Ok(alice) = user.create(tx, "DecisionAlice")
  let app = create_app(tx, alice)
  let #(get, _post, _token) = browser(tx, Some(alice))
  let authorize = fn(scopes, extra) {
    dispatch(get(authorize_params(app, scopes, extra))) |> outcome
  }
  let read = "posts:read"
  let read_write = "posts:read posts:write"

  // No consent yet: show the consent screen, except that prompt=none must
  // not show any UI
  assert authorize(read, []) == ConsentPage
  assert authorize(read, [#("prompt", "consent")]) == ConsentPage
  assert authorize(read, [#("prompt", "none")])
    == ClientError("consent_required")

  // With a consent that covers the request, a code is issued without UI
  // unless prompt=consent asks to show the screen again
  let assert Ok(_) =
    grant.upsert_consent(tx, alice.id, app.id, set.from_list([scope.PostsRead]))
  assert authorize(read, []) == Code
  assert authorize(read, [#("prompt", "none")]) == Code
  assert authorize(read, [#("prompt", "consent")]) == ConsentPage

  // Asking for more than was consented to needs the screen again
  assert authorize(read_write, []) == ConsentPage
  assert authorize(read_write, [#("prompt", "consent")]) == ConsentPage
  assert authorize(read_write, [#("prompt", "none")])
    == ClientError("consent_required")

  // prompt values that cannot be honoured go back to the client
  assert authorize(read, [#("prompt", "login")])
    == ClientError("login_required")
  assert authorize(read, [#("prompt", "select_account")])
    == ClientError("account_selection_required")
  assert authorize(read, [#("prompt", "none consent")])
    == ClientError("invalid_request")
}

pub fn authorize_get_without_session_goes_to_login_unless_prompt_none_test() {
  use tx <- test_helper.with_db
  let dispatch = dispatcher(tx)
  let assert Ok(alice) = user.create(tx, "DecisionOwner")
  let app = create_app(tx, alice)
  let #(get, _post, _token) = browser(tx, None)
  let authorize = fn(extra) {
    dispatch(get(authorize_params(app, "posts:read", extra))) |> outcome
  }

  assert authorize([]) == LoginPage
  assert authorize([#("prompt", "consent")]) == LoginPage
  assert authorize([#("prompt", "none")]) == ClientError("login_required")
  // Parameter errors are reported before the session is looked at
  assert authorize([#("response_mode", "fragment")])
    == ClientError("invalid_request")
}

pub fn authorize_post_checks_csrf_then_session_then_request_then_decision_test() {
  use tx <- test_helper.with_db
  let dispatch = dispatcher(tx)
  let assert Ok(alice) = user.create(tx, "DecisionPoster")
  let assert Ok(mallory) = user.create(tx, "DecisionOutsider")
  let app = create_app(tx, alice)
  let assert Ok(#(private_app, _)) =
    client.create_app(
      tx,
      alice.id,
      app_name,
      True,
      client.Private,
      client.Web,
      [redirect_uri],
      set.from_list([scope.PostsRead]),
    )
  let #(_, signed_in_post, signed_in_token) = browser(tx, Some(alice))
  let #(_, anonymous_post, anonymous_token) = browser(tx, None)
  let #(_, outsider_post, outsider_token) = browser(tx, Some(mallory))
  let form = fn(token, target, scopes, decision) {
    [
      #(csrf.form_field_name, token),
      ..authorize_params(target, scopes, [#("decision", decision)])
    ]
  }
  let submit = fn(post, form) { dispatch(post(form)) |> outcome }

  // CSRF comes first, then the session
  assert submit(anonymous_post, form("wrong", app, "posts:read", "approve"))
    == Status(403)
  assert submit(signed_in_post, form("wrong", app, "posts:read", "approve"))
    == Status(403)
  assert submit(
      anonymous_post,
      form(anonymous_token, app, "posts:read", "approve"),
    )
    == Status(401)

  // The posted request is validated again: an unknown client is answered
  // directly, a private client of someone else and a bad scope go back to the
  // client as errors
  let unknown_client =
    form(signed_in_token, app, "posts:read", "approve")
    |> list.key_set("client_id", "cli_00000000000000000000000000000000")
  assert submit(signed_in_post, unknown_client) == Status(400)
  assert submit(
      outsider_post,
      form(outsider_token, private_app, "posts:read", "approve"),
    )
    == ClientError("access_denied")
  assert submit(
      signed_in_post,
      form(signed_in_token, app, "openid posts:delete", "approve"),
    )
    == ClientError("invalid_scope")

  // Then the decision itself
  assert submit(signed_in_post, form(signed_in_token, app, "posts:read", ""))
    == ClientError("invalid_request")
  assert submit(
      signed_in_post,
      form(signed_in_token, app, "posts:read", "maybe"),
    )
    == ClientError("invalid_request")
  assert submit(
      signed_in_post,
      form(signed_in_token, app, "posts:read", "deny"),
    )
    == ClientError("access_denied")
  assert submit(
      signed_in_post,
      form(signed_in_token, app, "posts:read", "approve"),
    )
    == Code
}
