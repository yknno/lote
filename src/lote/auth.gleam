import lote/auth/session.{type SessionId}
import lote/rate_limit.{type Limiter}
import lote/realtime/pubsub.{type PubSub}
import pog

pub type Method {
  Password
}

pub type Auth {
  Auth(
    db: pog.Connection,
    secret_key_base: String,
    methods: List(Method),
    session_revocations: PubSub(SessionId),
    rate_limiter: Limiter,
  )
}
