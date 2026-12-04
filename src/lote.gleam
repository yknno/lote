import argv
import gleam/bytes_tree
import gleam/erlang/process.{type Subject}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/order
import gleam/otp/static_supervisor as supervisor
import gleam/result
import gleam/string
import gleam/time/duration
import gleam/time/timestamp.{type Timestamp}
import lote/auth.{type Auth, Auth, Password}
import lote/auth/session
import lote/auth/session_cleanup
import lote/config
import lote/db/pool
import lote/migrate
import lote/oidc.{type Oidc}
import lote/oidc/cleanup as oidc_cleanup
import lote/oidc/jwt
import lote/rate_limit
import lote/realtime/pubsub.{type PubSub}
import lote/web/client_ip
import lote/web/components/timeline
import lote/web/cookie_policy
import lote/web/csrf
import lote/web/origin
import lote/web/rate_policy
import lote/web/router
import lustre
import lustre/server_component
import mist.{type Connection, type ResponseData}
import pog
import wisp
import wisp/wisp_mist

pub fn main() -> Nil {
  case argv.load().arguments {
    // `entrypoint.sh run migrate` (production image) or `gleam run -- migrate`
    ["migrate"] -> migrate.main()
    _ -> serve()
  }
}

fn serve() -> Nil {
  wisp.configure_logger()

  let cfg = case config.load_strict() {
    Ok(loaded) -> loaded
    Error(err) -> {
      wisp.log_error("Invalid configuration: " <> config.format_error(err))
      panic as "Invalid configuration"
    }
  }
  let db_pool_name = process.new_name("lote_db")
  let db_config = pool.config(db_pool_name, cfg.database_url)
  let db = pog.named_connection(db_pool_name)

  let methods =
    list.filter_map(cfg.auth_adapters, fn(name) {
      case name {
        "password" -> Ok(Password)
        other -> {
          wisp.log_warning(
            "Unknown AUTH_ADAPTERS entry \"" <> other <> "\", ignoring",
          )
          Error(Nil)
        }
      }
    })

  let session_revocations_name = process.new_name("lote_session_revocations")
  let session_revocations = process.named_subject(session_revocations_name)

  let grant_revocations_name = process.new_name("lote_grant_revocations")
  let grant_revocations = process.named_subject(grant_revocations_name)

  let rate_limit_name = process.new_name("lote_rate_limit")
  let rate_limiter = case cfg.rate_limit_adapter {
    config.MemoryRateLimit ->
      rate_limit.memory_named(rate_limit_name, cfg.secret_key_base)
    config.PostgresRateLimit -> rate_limit.postgres(db, cfg.secret_key_base)
  }

  let auth_ctx =
    Auth(
      db:,
      secret_key_base: cfg.secret_key_base,
      methods:,
      session_revocations:,
      rate_limiter:,
    )

  let keyring = case
    jwt.load_keyring_from_pem(
      cfg.oidc_signing_key_pem,
      cfg.oidc_verify_keys_pem,
    )
  {
    Ok(#(kr, True)) -> {
      wisp.log_info(
        "OIDC_SIGNING_KEY_PEM not set; using ephemeral ES256 signing key",
      )
      kr
    }
    Ok(#(kr, False)) -> kr
    Error(err) -> {
      wisp.log_error("Invalid OIDC key configuration: " <> string.inspect(err))
      panic as "Invalid OIDC key configuration"
    }
  }

  let oidc_ctx =
    oidc.new_with_keyring(
      db,
      cfg.issuer_url,
      keyring,
      grant_revocations,
      rate_limiter,
    )

  let post_pubsub_name = process.new_name("lote_post_pubsub")
  let post_pubsub = process.named_subject(post_pubsub_name)

  let http_server =
    handler_with_oidc(
      db,
      post_pubsub,
      auth_ctx,
      oidc_ctx,
      cfg.trusted_proxy_hops,
    )
    |> mist.new
    |> mist.bind("0.0.0.0")
    |> mist.port(cfg.port)
    |> mist.supervised

  let sup_builder =
    supervisor.new(supervisor.OneForOne)
    |> supervisor.add(pool.supervised(db_config))
    |> supervisor.add(pubsub.supervised(
      session_revocations_name,
      session_revocations_adapter(cfg.pubsub_adapter, db, cfg.database_url),
    ))
    |> supervisor.add(pubsub.supervised(
      grant_revocations_name,
      grant_revocations_adapter(cfg.pubsub_adapter, db, cfg.database_url),
    ))
    |> supervisor.add(pubsub.supervised(
      post_pubsub_name,
      post_pubsub_adapter(cfg.pubsub_adapter, db, cfg.database_url),
    ))
    |> supervisor.add(session_cleanup.supervised(
      db,
      session_revocations,
      session_cleanup.default_interval_ms,
      session_cleanup.default_batch_limit,
    ))
    |> supervisor.add(oidc_cleanup.supervised(
      db,
      Some(grant_revocations),
      oidc_cleanup.default_interval_ms,
      oidc_cleanup.default_batch_limit,
    ))

  let sup_builder = case cfg.rate_limit_adapter {
    config.MemoryRateLimit ->
      sup_builder
      |> supervisor.add(rate_limit.supervised_memory(rate_limit_name))
    config.PostgresRateLimit ->
      sup_builder
      |> supervisor.add(rate_limit.supervised_postgres_cleanup(
        db,
        rate_limit.default_cleanup_interval_ms,
        rate_limit.default_cleanup_batch_limit,
      ))
  }

  let assert Ok(_) =
    sup_builder
    |> supervisor.add(http_server)
    |> supervisor.start

  process.sleep_forever()
}

pub const session_revocations_channel = "lote_session_revocations"

pub const grant_revocations_channel = "lote_grant_revocations"

pub const post_events_channel = "lote_post_events"

pub fn session_revocations_adapter(
  adapter_kind: config.PubSubAdapter,
  db: pog.Connection,
  database_url: String,
) -> pubsub.Adapter(session.SessionId) {
  case adapter_kind {
    config.MemoryPubSub -> pubsub.Memory
    config.PostgresPubSub ->
      pubsub.Postgres(
        db:,
        database_url:,
        channel: session_revocations_channel,
        encode: session.id_to_string,
        // Anything but a well-formed digest (including the empty string) is
        // dropped by the listener instead of reaching WebSocket processes.
        decode: session.id_from_string,
      )
  }
}

pub fn grant_revocations_adapter(
  adapter_kind: config.PubSubAdapter,
  db: pog.Connection,
  database_url: String,
) -> pubsub.Adapter(String) {
  case adapter_kind {
    config.MemoryPubSub -> pubsub.Memory
    config.PostgresPubSub ->
      pubsub.Postgres(
        db:,
        database_url:,
        channel: grant_revocations_channel,
        encode: fn(id) { id },
        decode: fn(raw) {
          case raw {
            "" -> Error(Nil)
            id -> Ok(id)
          }
        },
      )
  }
}

pub fn post_pubsub_adapter(
  adapter_kind: config.PubSubAdapter,
  db: pog.Connection,
  database_url: String,
) -> pubsub.Adapter(timeline.PostEvent) {
  case adapter_kind {
    config.MemoryPubSub -> pubsub.Memory
    config.PostgresPubSub ->
      pubsub.Postgres(
        db:,
        database_url:,
        channel: post_events_channel,
        encode: timeline.encode_post_event,
        decode: timeline.decode_post_event(db, _),
      )
  }
}

pub fn start_session_revocations_pubsub(
  adapter_kind: config.PubSubAdapter,
  db: pog.Connection,
  database_url: String,
) {
  session_revocations_adapter(adapter_kind, db, database_url)
  |> pubsub.start_with_adapter
}

pub fn start_grant_revocations_pubsub(
  adapter_kind: config.PubSubAdapter,
  db: pog.Connection,
  database_url: String,
) {
  grant_revocations_adapter(adapter_kind, db, database_url)
  |> pubsub.start_with_adapter
}

pub fn start_post_pubsub(
  adapter_kind: config.PubSubAdapter,
  db: pog.Connection,
  database_url: String,
) {
  post_pubsub_adapter(adapter_kind, db, database_url)
  |> pubsub.start_with_adapter
}

pub fn handler(
  db: pog.Connection,
  post_pubsub: PubSub(timeline.PostEvent),
  auth_ctx: Auth,
) -> fn(Request(Connection)) -> Response(ResponseData) {
  handler_with_proxy_hops(db, post_pubsub, auth_ctx, 0)
}

pub fn handler_with_proxy_hops(
  db: pog.Connection,
  post_pubsub: PubSub(timeline.PostEvent),
  auth_ctx: Auth,
  trusted_proxy_hops: Int,
) -> fn(Request(Connection)) -> Response(ResponseData) {
  handler_with_oidc(
    db,
    post_pubsub,
    auth_ctx,
    oidc.from_auth(auth_ctx),
    trusted_proxy_hops,
  )
}

pub fn handler_with_oidc(
  db: pog.Connection,
  post_pubsub: PubSub(timeline.PostEvent),
  auth_ctx: Auth,
  oidc_ctx: Oidc,
  trusted_proxy_hops: Int,
) -> fn(Request(Connection)) -> Response(ResponseData) {
  fn(req: Request(Connection)) -> Response(ResponseData) {
    let req =
      cookie_policy.apply_trusted_forwarded_proto(req, trusted_proxy_hops)
    let ip = client_ip.from_mist_request(req, trusted_proxy_hops)
    case request.path_segments(req) {
      ["ws"] -> serve_timeline_ws(req, db, post_pubsub, auth_ctx, ip)
      _ ->
        wisp_mist.handler(
          router.handle_request_with_oidc(
            _,
            auth_ctx,
            oidc_ctx,
            post_pubsub,
            ip,
          ),
          auth_ctx.secret_key_base,
        )(req)
    }
  }
}

const max_expiry_timer_ms = 86_400_000

pub const ws_connect_policy = rate_policy.ws_connect_policy

pub const ws_frame_policy = rate_policy.ws_frame_policy

/// How often an authenticated WebSocket re-checks its session in the
/// database. Revocations are normally delivered instantly via PubSub, but a
/// notification can be missed (e.g. while the Postgres LISTEN connection is
/// reconnecting, or when `pg_notify` fails and falls back to local-only
/// delivery on another node). This bounds how long a revoked session can keep
/// using an already-open WebSocket.
pub const session_recheck_interval_ms = 60_000

pub type WsMsg {
  ComponentMessage(server_component.ClientMessage(timeline.Msg))
  SessionRevoked(session.SessionId)
  SessionExpired
  SessionRecheck
}

pub type WsState {
  WsState(
    component: lustre.Runtime(timeline.Msg),
    self: Subject(server_component.ClientMessage(timeline.Msg)),
    session_id: Option(session.SessionId),
    session_expires_at: Option(Timestamp),
    expiry_subject: Option(Subject(Nil)),
    expiry_timer: Option(process.Timer),
    session_db: pog.Connection,
    recheck_subject: Option(Subject(Nil)),
    recheck_timer: Option(process.Timer),
    frame_tat_ms: Int,
  )
}

pub fn check_ws_connect_limit(
  limiter: rate_limit.Limiter,
  ip: String,
) -> rate_limit.Decision {
  rate_limit.check(
    limiter,
    rate_policy.ws_connect_ip_key(client_ip.rate_limit_bucket(ip)),
    ws_connect_policy,
  )
}

fn serve_timeline_ws(
  req: Request(Connection),
  db: pog.Connection,
  post_pubsub: PubSub(timeline.PostEvent),
  auth_ctx: Auth,
  ip: String,
) -> Response(ResponseData) {
  case origin.verify_same_origin(req) {
    False -> ws_rejection_response(req, 403, "Forbidden")

    True ->
      case check_ws_connect_limit(auth_ctx.rate_limiter, ip) {
        rate_limit.Limited(retry_after_seconds:) ->
          ws_rejection_response(req, 429, "Too Many Requests")
          |> response.set_header(
            "retry-after",
            int.to_string(retry_after_seconds),
          )

        rate_limit.Allowed(_) ->
          mist.websocket(
            request: req,
            on_init: fn(_conn) {
              ws_init_with_ip(req, db, post_pubsub, auth_ctx, ip)
            },
            handler: fn(state: WsState, msg, conn) {
              ws_handle_message(state, msg, fn(payload) {
                let _ = mist.send_text_frame(conn, payload)
                Nil
              })
            },
            on_close: ws_close,
          )
      }
  }
}

/// Plain-text rejection for the `/ws` upgrade endpoint. `/ws` bypasses the wisp
/// router middleware, so the security headers it would add (`nosniff`, HSTS)
/// are applied here explicitly.
pub fn ws_rejection_response(
  req: Request(body),
  status: Int,
  message: String,
) -> Response(ResponseData) {
  let resp =
    response.new(status)
    |> response.set_header("content-type", "text/plain; charset=utf-8")
    |> response.set_header("cache-control", "no-store")
    |> response.set_header("x-content-type-options", "nosniff")
    |> response.set_body(mist.Bytes(bytes_tree.from_string(message)))
  case router.should_send_hsts(req) {
    True ->
      response.set_header(
        resp,
        "strict-transport-security",
        router.hsts_header_value,
      )
    False -> resp
  }
}

pub fn ws_init(
  req: Request(body),
  db: pog.Connection,
  post_pubsub: PubSub(timeline.PostEvent),
  auth_ctx: Auth,
) -> #(WsState, Option(process.Selector(WsMsg))) {
  ws_init_with_ip(req, db, post_pubsub, auth_ctx, "127.0.0.1")
}

pub fn ws_init_with_ip(
  req: Request(body),
  db: pog.Connection,
  post_pubsub: PubSub(timeline.PostEvent),
  auth_ctx: Auth,
  client_ip: String,
) -> #(WsState, Option(process.Selector(WsMsg))) {
  let revocation_sub = process.new_subject()
  let candidate_session_id = session.session_id(req, auth_ctx.secret_key_base)
  case candidate_session_id {
    Some(_) -> pubsub.subscribe(auth_ctx.session_revocations, revocation_sub)
    None -> Nil
  }

  let active_session =
    session.current_session(req, auth_ctx.db, auth_ctx.secret_key_base)
  let #(current_user, session_id, session_expires_at, has_revocation_sub) = case
    active_session
  {
    Some(active) -> #(
      Some(active.user),
      Some(active.id),
      Some(active.expires_at),
      True,
    )
    None -> {
      case candidate_session_id {
        Some(_) ->
          pubsub.unsubscribe(auth_ctx.session_revocations, revocation_sub)
        None -> Nil
      }
      #(None, None, None, False)
    }
  }

  let #(expiry_subject, expiry_timer) = case session_expires_at {
    Some(expires_at) -> {
      let subject = process.new_subject()
      let timer =
        schedule_expiry_timer(subject, expires_at, timestamp.system_time())
      #(Some(subject), Some(timer))
    }
    None -> #(None, None)
  }

  let #(recheck_subject, recheck_timer) = case session_id {
    Some(_) -> {
      let subject = process.new_subject()
      let timer = process.send_after(subject, session_recheck_interval_ms, Nil)
      #(Some(subject), Some(timer))
    }
    None -> #(None, None)
  }

  let csrf_token =
    csrf.read_token(req, auth_ctx.secret_key_base)
    |> result.unwrap("")
  let flags =
    timeline.Flags(
      db:,
      pubsub: post_pubsub,
      rate_limiter: auth_ctx.rate_limiter,
      user: current_user,
      csrf_token:,
    )
  let assert Ok(component) =
    lustre.start_server_component(timeline.app_with_ip(client_ip), flags)
  let self = process.new_subject()
  let selector =
    process.new_selector()
    |> process.select_map(self, ComponentMessage)
  let selector = case has_revocation_sub {
    True ->
      selector
      |> process.select_map(revocation_sub, SessionRevoked)
    False -> selector
  }
  let selector = case expiry_subject {
    Some(subject) ->
      selector
      |> process.select_map(subject, fn(_) { SessionExpired })
    None -> selector
  }
  let selector = case recheck_subject {
    Some(subject) ->
      selector
      |> process.select_map(subject, fn(_) { SessionRecheck })
    None -> selector
  }

  server_component.register_subject(self)
  |> lustre.send(to: component)

  #(
    WsState(
      component:,
      self:,
      session_id:,
      session_expires_at:,
      expiry_subject:,
      expiry_timer:,
      session_db: auth_ctx.db,
      recheck_subject:,
      recheck_timer:,
      frame_tat_ms: rate_limit.now_ms(),
    ),
    Some(selector),
  )
}

pub fn ws_handle_message(
  state: WsState,
  msg: mist.WebsocketMessage(WsMsg),
  send_text: fn(String) -> Nil,
) -> mist.Next(WsState, WsMsg) {
  case msg {
    mist.Text(text) ->
      case
        is_session_expired(state.session_expires_at, timestamp.system_time())
      {
        True -> mist.stop()
        False ->
          case
            rate_limit.check_gcra(
              state.frame_tat_ms,
              rate_limit.now_ms(),
              ws_frame_policy,
            )
          {
            #(rate_limit.Limited(_), _) -> {
              wisp.log_warning(
                "WebSocket frame rate limit exceeded; closing connection",
              )
              mist.stop()
            }
            #(rate_limit.Allowed(_), new_tat_ms) -> {
              case
                json.parse(text, server_component.runtime_message_decoder())
              {
                Ok(runtime_msg) -> lustre.send(state.component, runtime_msg)
                Error(_) -> Nil
              }
              mist.continue(WsState(..state, frame_tat_ms: new_tat_ms))
            }
          }
      }

    mist.Custom(ComponentMessage(client_msg)) -> {
      let payload =
        client_msg
        |> server_component.client_message_to_json
        |> json.to_string
      send_text(payload)
      mist.continue(state)
    }

    mist.Custom(SessionRevoked(revoked_id)) ->
      case state.session_id {
        Some(sid) if sid == revoked_id -> mist.stop()
        _ -> mist.continue(state)
      }

    mist.Custom(SessionExpired) ->
      case state.session_expires_at, state.expiry_subject {
        Some(expires_at), Some(subject) -> {
          let now = timestamp.system_time()
          case is_session_expired(Some(expires_at), now) {
            True -> mist.stop()
            False -> {
              let timer = schedule_expiry_timer(subject, expires_at, now)
              mist.continue(WsState(..state, expiry_timer: Some(timer)))
            }
          }
        }
        _, _ -> mist.continue(state)
      }

    mist.Custom(SessionRecheck) ->
      case state.session_id, state.recheck_subject {
        Some(sid), Some(subject) ->
          case session.is_active(state.session_db, sid) {
            Ok(False) -> mist.stop()
            // On a transient DB error keep the connection (PubSub revocation
            // and the expiry timer still apply) and try again next interval.
            Ok(True) | Error(_) -> {
              let timer =
                process.send_after(subject, session_recheck_interval_ms, Nil)
              mist.continue(WsState(..state, recheck_timer: Some(timer)))
            }
          }
        _, _ -> mist.continue(state)
      }

    mist.Binary(_) ->
      case
        rate_limit.check_gcra(
          state.frame_tat_ms,
          rate_limit.now_ms(),
          ws_frame_policy,
        )
      {
        #(rate_limit.Limited(_), _) -> {
          wisp.log_warning(
            "WebSocket binary frame rate limit exceeded; closing connection",
          )
          mist.stop()
        }
        #(rate_limit.Allowed(_), new_tat_ms) ->
          mist.continue(WsState(..state, frame_tat_ms: new_tat_ms))
      }

    mist.Closed | mist.Shutdown -> mist.stop()
  }
}

pub fn ws_close(state: WsState) -> Nil {
  case state.expiry_timer {
    Some(timer) -> {
      let _ = process.cancel_timer(timer)
      Nil
    }
    None -> Nil
  }
  case state.recheck_timer {
    Some(timer) -> {
      let _ = process.cancel_timer(timer)
      Nil
    }
    None -> Nil
  }
  lustre.send(state.component, server_component.deregister_subject(state.self))
  lustre.send(state.component, lustre.shutdown())
}

fn is_session_expired(expires_at: Option(Timestamp), now: Timestamp) -> Bool {
  case expires_at {
    None -> False
    Some(exp) ->
      case timestamp.compare(now, exp) {
        order.Lt -> False
        order.Eq | order.Gt -> True
      }
  }
}

fn schedule_expiry_timer(
  subject: Subject(Nil),
  expires_at: Timestamp,
  now: Timestamp,
) -> process.Timer {
  let delay_ms = case timestamp.compare(now, expires_at) {
    order.Eq | order.Gt -> 0
    order.Lt -> {
      let remaining_ms =
        timestamp.difference(now, expires_at)
        |> duration.to_milliseconds
      // Add a small buffer so sub-millisecond truncation and Erlang timer-wheel
      // jitter do not routinely wake just before expires_at.
      int.clamp(remaining_ms + 5, min: 1, max: max_expiry_timer_ms)
    }
  }
  process.send_after(subject, delay_ms, Nil)
}
