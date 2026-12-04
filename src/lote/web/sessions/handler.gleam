import gleam/http
import gleam/list
import gleam/option.{None, Some}
import lote/auth.{type Auth}
import lote/auth/session
import lote/realtime/pubsub
import lote/web/csrf
import lote/web/guard
import lote/web/sessions/view
import wisp

pub fn handle_request(
  req: wisp.Request,
  segments: List(String),
  auth_ctx: Auth,
) -> wisp.Response {
  case req.method, segments {
    http.Get, [] -> handle_index(req, auth_ctx)
    _, [] -> wisp.method_not_allowed([http.Get, http.Head])

    http.Post, ["revoke-others"] -> handle_revoke_others(req, auth_ctx)
    _, ["revoke-others"] -> wisp.method_not_allowed([http.Post])

    http.Post, [public_id, "revoke"] ->
      handle_revoke_one(req, public_id, auth_ctx)
    _, [_, "revoke"] -> wisp.method_not_allowed([http.Post])

    _, _ -> wisp.not_found()
  }
}

fn handle_index(req: wisp.Request, auth_ctx: Auth) -> wisp.Response {
  use active <- guard.require_session_or_redirect(req, auth_ctx)
  use sessions <- guard.ok_or_internal_error(
    session.list_active_for_user(auth_ctx.db, active.user.id, active.id),
    "list active sessions",
  )
  use csrf_token <- guard.with_csrf_token(req, auth_ctx)
  view.index_page(active.user, sessions, csrf_token)
}

fn handle_revoke_one(
  req: wisp.Request,
  public_id: String,
  auth_ctx: Auth,
) -> wisp.Response {
  use _form, active <- guard.require_authenticated_form(req, auth_ctx)
  use revoked <- guard.ok_or_internal_error(
    session.revoke_by_public_id(auth_ctx.db, public_id, active.user.id),
    "revoke session",
  )

  case revoked {
    None -> wisp.not_found()
    Some(revoked_id) -> {
      pubsub.publish(auth_ctx.session_revocations, revoked_id)
      case revoked_id == active.id {
        True ->
          wisp.redirect(to: "/")
          |> session.clear_cookie(req, auth_ctx.secret_key_base)
          |> csrf.rotate_cookie(req, auth_ctx.secret_key_base)
        False -> wisp.redirect(to: "/sessions")
      }
    }
  }
}

fn handle_revoke_others(req: wisp.Request, auth_ctx: Auth) -> wisp.Response {
  use _form, active <- guard.require_authenticated_form(req, auth_ctx)
  use revoked_ids <- guard.ok_or_internal_error(
    session.revoke_others(auth_ctx.db, active.user.id, active.id),
    "revoke other sessions",
  )

  list.each(revoked_ids, pubsub.publish(auth_ctx.session_revocations, _))
  wisp.redirect(to: "/sessions")
}
