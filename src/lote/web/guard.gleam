//// Preconditions shared by the cookie-authenticated HTML handlers.
////
//// Each guard checks one thing and either answers with the response the
//// handlers have always used for that failure, or calls `next` with what it
//// established. A handler then reads as the list of preconditions it relies
//// on, and a new state-changing form handler gets the whole sequence from a
//// single call:
////
////     use form, active <- guard.require_authenticated_form(req, auth_ctx)
////
//// The sequence keeps the order the handlers already used: the CSRF token is
//// verified before the session is looked up, so a forged cross-site POST is
//// rejected without a database round trip, and the per-user write quota is
//// only charged once the user is known.

import gleam/option.{None, Some}
import gleam/string
import lote/auth.{type Auth}
import lote/auth/session.{type ActiveSession}
import lote/web/csrf
import lote/web/http_rate_limit
import wisp

pub const login_path = "/auth/login"

/// For HTML pages: continue with the active session, or redirect to the
/// login page when there is none.
pub fn require_session_or_redirect(
  req: wisp.Request,
  auth_ctx: Auth,
  next: fn(ActiveSession) -> wisp.Response,
) -> wisp.Response {
  case session.current_session(req, auth_ctx.db, auth_ctx.secret_key_base) {
    Some(active) -> next(active)
    None -> wisp.redirect(to: login_path)
  }
}

/// For form submissions and other non-page requests: continue with the
/// active session, or answer 401 when there is none.
pub fn require_session(
  req: wisp.Request,
  auth_ctx: Auth,
  next: fn(ActiveSession) -> wisp.Response,
) -> wisp.Response {
  case session.current_session(req, auth_ctx.db, auth_ctx.secret_key_base) {
    Some(active) -> next(active)
    None -> wisp.response(401)
  }
}

/// Parse the form body and verify its CSRF token against the signed cookie
/// (403 when it is missing or does not match).
pub fn require_csrf_form(
  req: wisp.Request,
  auth_ctx: Auth,
  next: fn(wisp.FormData) -> wisp.Response,
) -> wisp.Response {
  use form <- wisp.require_form(req)
  use _token <- csrf.require_form_token(
    req,
    form.values,
    auth_ctx.secret_key_base,
  )
  next(form)
}

/// Charge one write to the signed-in user's quota (429 when it is exhausted).
pub fn require_write_quota(
  auth_ctx: Auth,
  active: ActiveSession,
  next: fn() -> wisp.Response,
) -> wisp.Response {
  http_rate_limit.require_user_write(
    auth_ctx.rate_limiter,
    active.user.id,
    next,
  )
}

/// Everything a state-changing form submission from a signed-in user needs,
/// in order: a CSRF-checked form, an active session (401 otherwise) and the
/// per-user write quota.
pub fn require_authenticated_form(
  req: wisp.Request,
  auth_ctx: Auth,
  next: fn(wisp.FormData, ActiveSession) -> wisp.Response,
) -> wisp.Response {
  use form <- require_csrf_form(req, auth_ctx)
  use active <- require_session(req, auth_ctx)
  use <- require_write_quota(auth_ctx, active)
  next(form, active)
}

/// Render an HTML page that embeds the CSRF token, issuing the token cookie
/// when the request did not already carry a valid one.
pub fn with_csrf_token(
  req: wisp.Request,
  auth_ctx: Auth,
  render: fn(String) -> wisp.Response,
) -> wisp.Response {
  let #(csrf_token, should_set_cookie) =
    csrf.ensure_token(req, auth_ctx.secret_key_base)
  render(csrf_token)
  |> csrf.attach_cookie(
    req,
    csrf_token,
    auth_ctx.secret_key_base,
    should_set_cookie,
  )
}

/// Continue with the value of `result`, or log the error and answer 500.
/// `action` completes the sentence "Failed to ..." in the log line.
pub fn ok_or_internal_error(
  result: Result(a, e),
  action: String,
  next: fn(a) -> wisp.Response,
) -> wisp.Response {
  case result {
    Ok(value) -> next(value)
    Error(error) -> internal_error(action, error)
  }
}

/// Continue with the value of `result`, or answer with the response it
/// carries. For validators that already decide how a failure is answered,
/// such as an error page or a redirect back to an OAuth client.
pub fn ok_or_response(
  result: Result(a, wisp.Response),
  next: fn(a) -> wisp.Response,
) -> wisp.Response {
  case result {
    Ok(value) -> next(value)
    Error(response) -> response
  }
}

/// Log `error` and answer 500, so a failure that ends a request is never
/// silently dropped.
pub fn internal_error(action: String, error: e) -> wisp.Response {
  wisp.log_error("Failed to " <> action <> ": " <> string.inspect(error))
  wisp.internal_server_error()
}
