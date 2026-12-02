import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/set.{type Set}
import lote/auth.{type Auth}
import lote/auth/user.{type AuthUser}
import lote/db/post_repo.{type PostVia, PostVia}
import lote/oidc/cimd
import lote/oidc/client
import lote/oidc/jwt
import lote/oidc/scope.{type Scope}
import lote/rate_limit.{type Limiter}
import lote/realtime/pubsub.{type PubSub}
import pog

pub const default_issuer = "http://localhost:8080"

pub type Oidc {
  Oidc(
    db: pog.Connection,
    issuer: String,
    keyring: jwt.Keyring,
    cimd_fetcher: cimd.Fetcher,
    grant_revocations: Option(PubSub(String)),
    rate_limiter: Limiter,
  )
}

pub type Principal {
  Principal(
    user: AuthUser,
    sub: String,
    client_id: String,
    client_kind: client.Kind,
    client_visibility: client.Visibility,
    client_application_type: client.ApplicationType,
    client_name: String,
    client_redirect_uris: List(String),
    grant_public_id: String,
    scopes: Set(Scope),
    audience: String,
  )
}

pub type PostChannel {
  ApiChannel
  McpChannel
}

pub fn post_via(principal: Principal, channel: PostChannel) -> PostVia {
  let kind = case channel, principal.client_kind {
    McpChannel, _ -> post_repo.ViaMcp
    ApiChannel, client.SubordinateBot -> post_repo.ViaBot
    ApiChannel, _ -> post_repo.ViaApp
  }

  let label = case principal.client_kind, principal.client_visibility {
    client.Cimd, _ -> cimd.client_id_authority(principal.client_id)
    client.SubordinateBot, _ -> None
    _, client.Public -> Some(principal.client_name)
    _, client.Private -> None
  }

  PostVia(kind:, label:)
}

pub fn new(
  db: pog.Connection,
  issuer: String,
  grant_revocations: PubSub(String),
  rate_limiter: Limiter,
) -> Oidc {
  new_with_keyring(
    db,
    issuer,
    jwt.default_keyring(),
    grant_revocations,
    rate_limiter,
  )
}

pub fn new_with_keyring(
  db: pog.Connection,
  issuer: String,
  keyring: jwt.Keyring,
  grant_revocations: PubSub(String),
  rate_limiter: Limiter,
) -> Oidc {
  Oidc(
    db:,
    issuer:,
    keyring:,
    cimd_fetcher: cimd.default_fetcher(),
    grant_revocations: Some(grant_revocations),
    rate_limiter:,
  )
}

pub fn from_auth(auth_ctx: Auth) -> Oidc {
  Oidc(
    db: auth_ctx.db,
    issuer: default_issuer,
    keyring: jwt.default_keyring(),
    cimd_fetcher: cimd.default_fetcher(),
    grant_revocations: None,
    rate_limiter: auth_ctx.rate_limiter,
  )
}

pub fn with_cimd_fetcher(oidc_ctx: Oidc, fetcher: cimd.Fetcher) -> Oidc {
  Oidc(..oidc_ctx, cimd_fetcher: fetcher)
}

pub fn publish_revocation(oidc: Oidc, grant_public_id: String) -> Nil {
  case oidc.grant_revocations {
    Some(subject) -> pubsub.publish(subject, grant_public_id)
    None -> Nil
  }
}

pub fn publish_revocations(oidc: Oidc, grant_public_ids: List(String)) -> Nil {
  case oidc.grant_revocations {
    Some(subject) ->
      list.each(grant_public_ids, fn(id) { pubsub.publish(subject, id) })
    None -> Nil
  }
}

pub fn has_scope(principal: Principal, required: Scope) -> Bool {
  set.contains(principal.scopes, required)
}
