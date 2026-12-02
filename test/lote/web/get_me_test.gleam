import gleam/dynamic/decode
import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/json
import gleam/option.{type Option, None, Some}
import gleam/set
import gleam/string
import lote/auth.{Auth, Password}
import lote/auth/session
import lote/auth/user
import lote/oidc.{type Oidc}
import lote/oidc/client
import lote/oidc/grant
import lote/oidc/jwt
import lote/oidc/scope.{type Scope}
import lote/oidc/token
import lote/rate_limit
import lote/realtime/pubsub
import lote/test_helper
import lote/web/router
import wisp
import wisp/simulate

const test_secret = "get_me_test_secret_key_base_0123456789abcdefghijklmnopqr"

const test_issuer = "https://lote.example"

const valid_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

type MePayload {
  MePayload(
    sub: String,
    name: Option(String),
    client_id: String,
    scopes: List(String),
  )
}

pub fn api_v1_me_and_mcp_get_me_identity_and_privacy_test() {
  use tx <- test_helper.with_db
  let assert Ok(session_revocations) = pubsub.start()
  let assert Ok(grant_revocations) = pubsub.start()
  let assert Ok(post_pubsub) = pubsub.start()
  let limiter = rate_limit.disabled()
  let keyring = jwt.new_keyring(jwt.generate_signing_key(), [])

  let auth_ctx =
    Auth(
      db: tx,
      secret_key_base: test_secret,
      methods: [Password],
      session_revocations:,
      rate_limiter: limiter,
    )
  let oidc_ctx =
    oidc.new_with_keyring(tx, test_issuer, keyring, grant_revocations, limiter)
  let dispatch = fn(req: wisp.Request) {
    router.handle_request_with_oidc(
      req,
      auth_ctx,
      oidc_ctx,
      post_pubsub,
      "198.51.100.77",
    )
  }

  let assert Ok(alice) = user.create(tx, "AliceWhoami")

  // 1. Unauthenticated & cookie-only requests -> 401 with RFC 9728 WWW-Authenticate
  let unauth_resp = dispatch(simulate.request(http.Get, "/api/v1/me"))
  assert unauth_resp.status == 401
  let assert Ok(www_auth) = response.get_header(unauth_resp, "www-authenticate")
  assert string.contains(
    www_auth,
    "resource_metadata=\"https://lote.example/.well-known/oauth-protected-resource\"",
  )

  let browser_init = simulate.browser_request(http.Get, "/")
  let assert Ok(cookie_carrier) =
    session.create(
      wisp.response(200),
      browser_init,
      tx,
      test_secret,
      user.AuthUser(id: alice.id, name: alice.name),
    )
  let cookie_only_resp =
    simulate.browser_request(http.Get, "/api/v1/me")
    |> simulate.session(browser_init, cookie_carrier)
    |> dispatch
  assert cookie_only_resp.status == 401

  // Method / subpath checks
  let post_me = dispatch(simulate.request(http.Post, "/api/v1/me"))
  assert post_me.status == 405
  assert response.get_header(post_me, "allow") == Ok("GET, HEAD")
  assert dispatch(simulate.request(http.Get, "/api/v1/me/extra")).status == 404

  // 2. Write-only Subordinate Bot (no `openid`, only `posts:write`) can inspect account
  let assert Ok(bot) =
    client.create_subordinate_bot(
      tx,
      alice.id,
      "WriteOnlyBot",
      set.from_list([scope.PostsWrite]),
      "key-1",
      None,
    )
  let assert Ok(bot_tok) =
    token.issue_client_credentials(
      oidc_ctx,
      bot.client.client_id,
      bot.secret.secret,
      None,
      None,
      "Bot/1.0",
    )

  let bot_me_resp =
    simulate.request(http.Get, "/api/v1/me")
    |> request.set_header("authorization", "Bearer " <> bot_tok.access_token)
    |> dispatch
  assert bot_me_resp.status == 200
  let bot_me = decode_api_me(bot_me_resp)
  assert bot_me.name == Some("AliceWhoami")
  assert bot_me.client_id == bot.client.client_id
  assert bot_me.scopes == ["posts:write"]
  assert bot_me.sub != ""

  // 3. OIDC `openid`-only token (without `profile` or `posts:*`) hides `name` (`null`)
  let #(openid_only_app_id, openid_only_tok) =
    mint_oauth_token(oidc_ctx, alice.id, [scope.OpenId], None)
  let openid_me_resp =
    simulate.request(http.Get, "/api/v1/me")
    |> request.set_header("authorization", "Bearer " <> openid_only_tok)
    |> dispatch
  assert openid_me_resp.status == 200
  let openid_me = decode_api_me(openid_me_resp)
  assert openid_me.sub == bot_me.sub
  assert openid_me.name == None
  assert openid_me.client_id == openid_only_app_id
  assert openid_me.scopes == ["openid"]

  // With `openid profile`, `name` is disclosed
  let #(_, profile_tok) =
    mint_oauth_token(oidc_ctx, alice.id, [scope.OpenId, scope.Profile], None)
  let profile_me_resp =
    simulate.request(http.Get, "/api/v1/me")
    |> request.set_header("authorization", "Bearer " <> profile_tok)
    |> dispatch
  assert profile_me_resp.status == 200
  assert decode_api_me(profile_me_resp).name == Some("AliceWhoami")

  // 4. MCP-bound token (`resource=https://lote.example/mcp`) is rejected on `/api/v1/me`
  // but succeeds on MCP `get_me` tool!
  let #(mcp_client_id, mcp_tok) =
    mint_oauth_token(
      oidc_ctx,
      alice.id,
      [scope.PostsWrite],
      Some("https://lote.example/mcp"),
    )
  let cross_aud_resp =
    simulate.request(http.Get, "/api/v1/me")
    |> request.set_header("authorization", "Bearer " <> mcp_tok)
    |> dispatch
  assert cross_aud_resp.status == 401

  let mcp_me_resp = call_mcp_get_me(dispatch, mcp_tok, json.object([]))
  assert mcp_me_resp.status == 200
  let mcp_me = decode_mcp_me(mcp_me_resp)
  assert mcp_me.sub == bot_me.sub
  assert mcp_me.name == Some("AliceWhoami")
  assert mcp_me.client_id == mcp_client_id
  assert mcp_me.scopes == ["posts:write"]

  // Unexpected arguments to MCP `get_me` return tool execution error (`isError: true`)
  let bad_args_resp =
    call_mcp_get_me(
      dispatch,
      mcp_tok,
      json.object([#("unexpected", json.bool(True))]),
    )
  assert bad_args_resp.status == 200
  assert json.parse(
      simulate.read_body(bad_args_resp),
      decode.at(["result", "isError"], decode.bool),
    )
    == Ok(True)
}

fn mint_oauth_token(
  oidc_ctx: Oidc,
  user_id: Int,
  scopes: List(Scope),
  resource: Option(String),
) -> #(String, String) {
  let scope_set = set.from_list(scopes)
  let redirect_uri = "http://127.0.0.1:52100/callback"
  let assert Ok(#(app, _)) =
    client.create_app(
      oidc_ctx.db,
      user_id,
      "MeTestApp",
      False,
      client.Public,
      client.Native,
      [redirect_uri],
      scope_set,
    )
  let target_audience = option.unwrap(resource, oidc_ctx.issuer)
  let assert Ok(#(consent_id, _)) = case resource {
    None -> {
      let assert Ok(#(id, pub_id, _)) =
        grant.upsert_consent(oidc_ctx.db, user_id, app.id, scope_set)
      Ok(#(id, pub_id))
    }
    Some(_) -> grant.ensure_consent_row(oidc_ctx.db, user_id, app.id)
  }
  let challenge = token.compute_pkce_s256_challenge(valid_verifier)
  let assert Ok(#(code, _)) =
    token.issue_authorization_code(
      oidc_ctx.db,
      consent_id,
      scope_set,
      target_audience,
      redirect_uri,
      challenge,
      None,
      "MeClient/1.0",
    )
  let assert Ok(issued) =
    token.exchange_authorization_code(
      oidc_ctx,
      app,
      code,
      redirect_uri,
      valid_verifier,
      resource,
    )
  #(app.client_id, issued.access_token)
}

fn call_mcp_get_me(
  dispatch: fn(wisp.Request) -> wisp.Response,
  access_token: String,
  arguments: json.Json,
) -> wisp.Response {
  let payload =
    json.object([
      #("jsonrpc", json.string("2.0")),
      #("id", json.int(1)),
      #("method", json.string("tools/call")),
      #(
        "params",
        json.object([
          #("name", json.string("get_me")),
          #("arguments", arguments),
          #(
            "_meta",
            json.object([
              #(
                "io.modelcontextprotocol/protocolVersion",
                json.string("2026-07-28"),
              ),
              #("io.modelcontextprotocol/clientCapabilities", json.object([])),
              #(
                "io.modelcontextprotocol/clientInfo",
                json.object([
                  #("name", json.string("me-test")),
                  #("version", json.string("1.0.0")),
                ]),
              ),
            ]),
          ),
        ]),
      ),
    ])
    |> json.to_string

  simulate.request(http.Post, "/mcp")
  |> simulate.string_body(payload)
  |> request.set_header("content-type", "application/json")
  |> request.set_header("accept", "application/json, text/event-stream")
  |> request.set_header("authorization", "Bearer " <> access_token)
  |> request.set_header("mcp-protocol-version", "2026-07-28")
  |> request.set_header("mcp-method", "tools/call")
  |> request.set_header("mcp-name", "get_me")
  |> dispatch
}

fn me_decoder() -> decode.Decoder(MePayload) {
  use sub <- decode.subfield(["user", "sub"], decode.string)
  use name <- decode.subfield(["user", "name"], decode.optional(decode.string))
  use client_id <- decode.field("client_id", decode.string)
  use scopes <- decode.field("scopes", decode.list(decode.string))
  decode.success(MePayload(sub:, name:, client_id:, scopes:))
}

fn decode_api_me(resp: wisp.Response) -> MePayload {
  let assert Ok(me) = json.parse(simulate.read_body(resp), me_decoder())
  me
}

fn decode_mcp_me(resp: wisp.Response) -> MePayload {
  let assert Ok(me) =
    json.parse(
      simulate.read_body(resp),
      decode.at(["result", "structuredContent"], me_decoder()),
    )
  me
}
