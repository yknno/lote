import gleam/http
import gleam/http/response
import gleam/option.{None, Some}
import lote/auth.{type Auth}
import lote/oidc.{type Oidc}
import lote/oidc/grant
import lote/web/guard
import lote/web/settings/grants_view
import wisp

pub fn handle_request(
  req: wisp.Request,
  segments: List(String),
  auth_ctx: Auth,
  oidc_ctx: Oidc,
) -> wisp.Response {
  case req.method, segments {
    http.Get, [] -> handle_index(req, auth_ctx, oidc_ctx)
    _, [] -> wisp.method_not_allowed([http.Get, http.Head])

    http.Post, ["consents", consent_public_id, "revoke"] ->
      handle_revoke_consent(req, consent_public_id, auth_ctx, oidc_ctx)
    _, ["consents", _, "revoke"] -> wisp.method_not_allowed([http.Post])

    http.Post, [grant_public_id, "revoke"] ->
      handle_revoke_grant(req, grant_public_id, auth_ctx, oidc_ctx)
    _, [_, "revoke"] -> wisp.method_not_allowed([http.Post])

    _, _ -> wisp.not_found()
  }
}

fn handle_index(
  req: wisp.Request,
  auth_ctx: Auth,
  oidc_ctx: Oidc,
) -> wisp.Response {
  use active <- guard.require_session_or_redirect(req, auth_ctx)
  use consents <- guard.ok_or_internal_error(
    grant.list_consents_for_user(oidc_ctx.db, active.user.id),
    "list consents",
  )
  use active_grants <- guard.ok_or_internal_error(
    grant.list_active_grants_for_user(oidc_ctx.db, active.user.id),
    "list active grants",
  )
  use csrf_token <- guard.with_csrf_token(req, auth_ctx)
  grants_view.index_page(active.user, consents, active_grants, csrf_token)
  |> response.set_header("cache-control", "no-store")
}

fn handle_revoke_consent(
  req: wisp.Request,
  consent_public_id: String,
  auth_ctx: Auth,
  oidc_ctx: Oidc,
) -> wisp.Response {
  use _form, active <- guard.require_authenticated_form(req, auth_ctx)
  use revoked <- guard.ok_or_internal_error(
    grant.revoke_consent_by_public_id(
      oidc_ctx.db,
      consent_public_id,
      active.user.id,
    ),
    "revoke consent",
  )

  case revoked {
    None -> wisp.not_found()
    Some(revoked_grant_ids) -> {
      oidc.publish_revocations(oidc_ctx, revoked_grant_ids)
      wisp.redirect(to: "/settings/grants")
    }
  }
}

fn handle_revoke_grant(
  req: wisp.Request,
  grant_public_id: String,
  auth_ctx: Auth,
  oidc_ctx: Oidc,
) -> wisp.Response {
  use _form, active <- guard.require_authenticated_form(req, auth_ctx)
  use revoked <- guard.ok_or_internal_error(
    grant.revoke_grant_by_public_id(
      oidc_ctx.db,
      grant_public_id,
      active.user.id,
    ),
    "revoke grant",
  )

  case revoked {
    None -> wisp.not_found()
    Some(gid) -> {
      oidc.publish_revocations(oidc_ctx, [gid])
      wisp.redirect(to: "/settings/grants")
    }
  }
}
