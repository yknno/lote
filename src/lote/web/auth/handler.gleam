import gleam/http
import gleam/list
import gleam/option.{None, Some}
import lote/auth.{type Auth, Password}
import lote/auth/session
import lote/realtime/pubsub
import lote/web/auth/password_handler
import lote/web/auth/return_to
import lote/web/auth/view
import lote/web/csrf
import lote/web/guard
import wisp

pub fn handle_request(
  req: wisp.Request,
  segments: List(String),
  auth_ctx: Auth,
  client_ip: String,
) -> wisp.Response {
  case req.method, segments {
    http.Get, ["login"] -> {
      let safe_return_to =
        wisp.get_query(req)
        |> list.key_find("return_to")
        |> option.from_result
        |> return_to.sanitize
      use csrf_token <- guard.with_csrf_token(req, auth_ctx)
      view.login_page_with_return_to(
        auth_ctx.methods,
        None,
        csrf_token,
        safe_return_to,
        200,
      )
    }

    http.Post, ["logout"] -> {
      // Logout deliberately needs neither an active session nor write quota:
      // it must always be able to clear whatever cookie the browser holds.
      use _form <- guard.require_csrf_form(req, auth_ctx)
      let revoked_id = session.session_id(req, auth_ctx.secret_key_base)
      let resp =
        wisp.redirect(to: "/")
        |> session.destroy(req, auth_ctx.db, auth_ctx.secret_key_base)
        |> csrf.rotate_cookie(req, auth_ctx.secret_key_base)
      case revoked_id {
        Some(id) -> pubsub.publish(auth_ctx.session_revocations, id)
        None -> Nil
      }
      resp
    }

    _, ["password", ..rest] ->
      case list.contains(auth_ctx.methods, Password) {
        True -> password_handler.handle(req, rest, auth_ctx, client_ip)
        False -> wisp.not_found()
      }

    _, _ -> wisp.not_found()
  }
}
