import gleam/http
import gleam/http/response
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import lote/auth.{type Auth, Auth, Password}
import lote/auth/session
import lote/auth/user.{type AuthUser}
import lote/rate_limit
import lote/realtime/pubsub
import lote/test_helper
import lote/web/csrf
import lote/web/guard
import lote/web/http_rate_limit
import pog
import wisp
import wisp/simulate

const secret = "guard_test_secret_key_base_0123456789abcdefghijklmnopqrstuvwxyz"

fn auth_ctx(db: pog.Connection, rate_limiter: rate_limit.Limiter) -> Auth {
  let assert Ok(session_revocations) = pubsub.start()
  Auth(
    db:,
    secret_key_base: secret,
    methods: [Password],
    session_revocations:,
    rate_limiter:,
  )
}

fn reached(label: String) -> wisp.Response {
  wisp.ok() |> wisp.string_body("reached " <> label)
}

/// A browser that holds a CSRF cookie (and a session cookie when `signed_in`
/// is given). Returns a builder for form POSTs from that browser together
/// with the CSRF token its pages would embed.
fn browser(
  db: pog.Connection,
  signed_in: Option(AuthUser),
) -> #(fn(List(#(String, String))) -> wisp.Request, String) {
  let first_req = simulate.browser_request(http.Get, "/")
  let first_resp = case signed_in {
    Some(signed_in_user) -> {
      let assert Ok(resp) =
        session.create(wisp.ok(), first_req, db, secret, signed_in_user)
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

  let post = fn(form: List(#(String, String))) {
    simulate.browser_request(http.Post, "/guarded")
    |> simulate.session(page_req, page_resp)
    |> simulate.form_body(form)
  }
  #(post, token)
}

pub fn require_csrf_form_rejects_missing_or_wrong_token_test() {
  use tx <- test_helper.with_db
  let ctx = auth_ctx(tx, rate_limit.disabled())
  let #(post, token) = browser(tx, None)
  let guarded = fn(req) {
    guard.require_csrf_form(req, ctx, fn(form) {
      reached(list.key_find(form.values, "name") |> result.unwrap(""))
    })
  }

  assert guarded(post([#("name", "no-token")])).status == 403
  assert guarded(post([#(csrf.form_field_name, "wrong"), #("name", "x")])).status
    == 403

  let resp = guarded(post([#(csrf.form_field_name, token), #("name", "alice")]))
  assert resp.status == 200
  assert simulate.read_body(resp) == "reached alice"
}

pub fn require_authenticated_form_checks_csrf_then_session_then_quota_test() {
  use tx <- test_helper.with_db
  let assert Ok(limiter) = rate_limit.start_memory(secret)
  let ctx = auth_ctx(tx, limiter)
  let assert Ok(alice) = user.create(tx, "Guard Alice")
  let guarded = fn(req) {
    guard.require_authenticated_form(req, ctx, fn(_form, active) {
      reached(int.to_string(active.user.id))
    })
  }

  // A valid CSRF token without a session is not enough.
  let #(anon_post, anon_token) = browser(tx, None)
  assert guarded(anon_post([#(csrf.form_field_name, anon_token)])).status == 401

  // A session without the CSRF token is rejected before anything else, and
  // does not use up the user's write quota.
  let #(alice_post, alice_token) = browser(tx, Some(alice))
  assert guarded(alice_post([])).status == 403

  // With both, every request of the burst reaches the handler as Alice ...
  let _ =
    int.range(
      from: 0,
      to: http_rate_limit.write_policy.burst,
      with: Nil,
      run: fn(_, _) {
        let resp = guarded(alice_post([#(csrf.form_field_name, alice_token)]))
        assert resp.status == 200
        assert simulate.read_body(resp) == "reached " <> int.to_string(alice.id)
        Nil
      },
    )

  // ... and the next one is rate limited.
  let limited = guarded(alice_post([#(csrf.form_field_name, alice_token)]))
  assert limited.status == 429
  assert result.is_ok(response.get_header(limited, "retry-after"))

  rate_limit.stop_memory(limiter)
}

pub fn require_session_or_redirect_sends_anonymous_pages_to_login_test() {
  use tx <- test_helper.with_db
  let ctx = auth_ctx(tx, rate_limit.disabled())
  let page = fn(req) {
    guard.require_session_or_redirect(req, ctx, fn(active) {
      reached(active.user.name)
    })
  }

  let anon = page(simulate.browser_request(http.Get, "/sessions"))
  assert anon.status == 303
  assert response.get_header(anon, "location") == Ok(guard.login_path)

  let assert Ok(bob) = user.create(tx, "Guard Bob")
  let login_req = simulate.browser_request(http.Post, "/auth/password/login")
  let assert Ok(login_resp) =
    session.create(wisp.ok(), login_req, tx, secret, bob)
  let signed_in =
    simulate.browser_request(http.Get, "/sessions")
    |> simulate.session(login_req, login_resp)
    |> page
  assert signed_in.status == 200
  assert simulate.read_body(signed_in) == "reached Guard Bob"
}

pub fn with_csrf_token_issues_the_cookie_only_when_missing_test() {
  use tx <- test_helper.with_db
  let ctx = auth_ctx(tx, rate_limit.disabled())
  let render = fn(token) { wisp.ok() |> wisp.string_body(token) }

  let first_req = simulate.browser_request(http.Get, "/")
  let first = guard.with_csrf_token(first_req, ctx, render)
  let token = simulate.read_body(first)
  assert token != ""
  assert result.is_ok(response.get_header(first, "set-cookie"))

  let second =
    simulate.browser_request(http.Get, "/")
    |> simulate.session(first_req, first)
    |> guard.with_csrf_token(ctx, render)
  assert simulate.read_body(second) == token
  assert response.get_header(second, "set-cookie") == Error(Nil)
}

pub fn ok_or_internal_error_answers_500_without_calling_next_test() {
  let failed =
    guard.ok_or_internal_error(Error("expected test failure"), "run", fn(_) {
      reached("next")
    })
  assert failed.status == 500

  let succeeded =
    guard.ok_or_internal_error(Ok(42), "run", fn(value) {
      reached(int.to_string(value))
    })
  assert simulate.read_body(succeeded) == "reached 42"
}
