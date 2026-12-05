import gleam/dynamic/decode
import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/json
import gleam/option.{None, Some}
import gleam/set
import gleam/string
import lote/auth.{Auth, Password}
import lote/auth/user
import lote/oidc
import lote/oidc/cimd
import lote/oidc/client
import lote/oidc/grant
import lote/oidc/jwt
import lote/oidc/scope
import lote/oidc/token
import lote/rate_limit
import lote/realtime/pubsub
import lote/test_helper
import lote/web/router
import wisp
import wisp/simulate

const test_secret = "cors_policy_test_secret_key_base_0123456789abcdefghijklmnop"

const test_issuer = "https://lote.example"

const valid_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

pub fn endpoint_specific_cors_and_redirect_uri_origin_enforcement_test() {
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

  let inspector_cid = "https://inspector.example/oauth/client.json"
  let inspector_cb = "http://127.0.0.1/oauth/callback"
  let inspector_doc =
    json.object([
      #("client_id", json.string(inspector_cid)),
      #("client_name", json.string("MCP Inspector")),
      #("application_type", json.string("native")),
      #("redirect_uris", json.array([inspector_cb], json.string)),
      #("token_endpoint_auth_method", json.string("none")),
      #(
        "grant_types",
        json.array(["authorization_code", "refresh_token"], json.string),
      ),
      #("scope", json.string("openid profile posts:read posts:write")),
    ])
    |> json.to_string

  let fetcher = fn(_url) {
    Ok(
      cimd.FetchResponse(
        status: 200,
        content_type: "application/json",
        cache_control: Some("max-age=300"),
        body: <<inspector_doc:utf8>>,
      ),
    )
  }

  let oidc_ctx =
    oidc.new_with_keyring(tx, test_issuer, keyring, grant_revocations, limiter)
    |> oidc.with_cimd_fetcher(fetcher)

  let dispatch = fn(req: wisp.Request) {
    router.handle_request_with_oidc(
      req,
      auth_ctx,
      oidc_ctx,
      post_pubsub,
      "198.51.100.55",
    )
  }

  let assert Ok(alice) = user.create(tx, "AliceCors")
  let all_scopes =
    set.from_list([
      scope.OpenId,
      scope.Profile,
      scope.OfflineAccess,
      scope.PostsRead,
      scope.PostsWrite,
    ])

  // -------------------------------------------------------------------------
  // 1. Cookie routes NEVER allow cross-origin
  // -------------------------------------------------------------------------
  let cross_logout =
    simulate.request(http.Post, "/auth/logout")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://spa.example")
    |> dispatch
  assert cross_logout.status == 400
  assert response.get_header(cross_logout, "access-control-allow-origin")
    == Error(Nil)

  // -------------------------------------------------------------------------
  // 2. `/oidc/introspect` rejects OPTIONS and cross-origin POSTs even for ConfidentialApp
  // -------------------------------------------------------------------------
  let conf_cb = "https://conf.example/callback"
  let assert Ok(#(conf_app, Some(conf_secret))) =
    client.create_app(
      tx,
      alice.id,
      "ConfBackend",
      True,
      client.Public,
      client.Web,
      [conf_cb],
      all_scopes,
    )

  let introspect_opt =
    simulate.request(http.Options, "/oidc/introspect")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://conf.example")
    |> dispatch
  assert introspect_opt.status == 405
  assert response.get_header(introspect_opt, "access-control-allow-origin")
    == Error(Nil)

  let introspect_cross =
    simulate.request(http.Post, "/oidc/introspect")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://conf.example")
    |> simulate.form_body([
      #("client_id", conf_app.client_id),
      #("client_secret", conf_secret.secret),
      #("token", "lote_at_dummy"),
    ])
    |> dispatch
  assert introspect_cross.status == 403
  assert response.get_header(introspect_cross, "access-control-allow-origin")
    == Error(Nil)

  // ConfidentialApp cross-origin `/oidc/token` is also rejected without burning auth code!
  let assert Ok(#(conf_consent_id, _, _)) =
    grant.upsert_consent(tx, alice.id, conf_app.id, all_scopes)
  let challenge = token.compute_pkce_s256_challenge(valid_verifier)
  let assert Ok(#(conf_code, _)) =
    token.issue_authorization_code(
      tx,
      conf_consent_id,
      all_scopes,
      test_issuer,
      conf_cb,
      challenge,
      None,
      "Conf/1.0",
    )

  let conf_cross_tok =
    simulate.request(http.Post, "/oidc/token")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://conf.example")
    |> simulate.form_body([
      #("grant_type", "authorization_code"),
      #("client_id", conf_app.client_id),
      #("client_secret", conf_secret.secret),
      #("code", conf_code),
      #("redirect_uri", conf_cb),
      #("code_verifier", valid_verifier),
    ])
    |> dispatch
  assert conf_cross_tok.status == 403
  assert response.get_header(conf_cross_tok, "access-control-allow-origin")
    == Error(Nil)

  // Server-to-server (no Origin) still exchanges `conf_code` cleanly
  let conf_s2s_tok =
    simulate.request(http.Post, "/oidc/token")
    |> simulate.form_body([
      #("grant_type", "authorization_code"),
      #("client_id", conf_app.client_id),
      #("client_secret", conf_secret.secret),
      #("code", conf_code),
      #("redirect_uri", conf_cb),
      #("code_verifier", valid_verifier),
    ])
    |> dispatch
  assert conf_s2s_tok.status == 200
  let conf_at = decode_field(conf_s2s_tok, "access_token")

  // ConfidentialApp token is also rejected if sent from a cross-origin browser to `/api/v1/posts`
  let conf_browser_api =
    simulate.request(http.Get, "/api/v1/posts")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://conf.example")
    |> request.set_header("authorization", "Bearer " <> conf_at)
    |> dispatch
  assert conf_browser_api.status == 403
  assert response.get_header(conf_browser_api, "access-control-allow-origin")
    == Error(Nil)

  // -------------------------------------------------------------------------
  // 3. SubordinateBot rejects cross-origin `/oidc/token` and `/api/v1/posts`
  // -------------------------------------------------------------------------
  let assert Ok(bot) =
    client.create_subordinate_bot(
      tx,
      alice.id,
      "CorsBot",
      set.from_list([scope.PostsRead]),
      "k1",
      None,
    )
  let bot_cross_tok =
    simulate.request(http.Post, "/oidc/token")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://spa.example")
    |> simulate.form_body([
      #("grant_type", "client_credentials"),
      #("client_id", bot.client.client_id),
      #("client_secret", bot.secret.secret),
    ])
    |> dispatch
  assert bot_cross_tok.status == 403

  let assert Ok(bot_issued) =
    token.issue_client_credentials(
      oidc_ctx,
      bot.client.client_id,
      bot.secret.secret,
      None,
      None,
      "Bot/1.0",
    )
  let bot_cross_api =
    simulate.request(http.Get, "/api/v1/posts")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://spa.example")
    |> request.set_header("authorization", "Bearer " <> bot_issued.access_token)
    |> dispatch
  assert bot_cross_api.status == 403

  // -------------------------------------------------------------------------
  // 4. PublicApp (`Web`) succeeds ONLY from its registered `redirect_uris` origin
  // -------------------------------------------------------------------------
  let spa_cb = "https://spa.example/auth/callback"
  let assert Ok(#(spa_app, None)) =
    client.create_app(
      tx,
      alice.id,
      "Web SPA",
      False,
      client.Public,
      client.Web,
      [spa_cb],
      all_scopes,
    )
  let assert Ok(#(spa_consent_id, _, _)) =
    grant.upsert_consent(tx, alice.id, spa_app.id, all_scopes)
  let assert Ok(#(spa_code, _)) =
    token.issue_authorization_code(
      tx,
      spa_consent_id,
      all_scopes,
      test_issuer,
      spa_cb,
      challenge,
      None,
      "SPA/1.0",
    )

  // Preflight OPTIONS on `/oidc/token`, `/oidc/userinfo`, and `/api/v1/posts`
  let tok_preflight =
    simulate.request(http.Options, "/oidc/token")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://spa.example")
    |> dispatch
  assert tok_preflight.status == 204
  assert response.get_header(tok_preflight, "access-control-allow-origin")
    == Ok("https://spa.example")

  let api_preflight =
    simulate.request(http.Options, "/api/v1/posts")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://spa.example")
    |> dispatch
  assert api_preflight.status == 204
  assert response.get_header(api_preflight, "access-control-allow-origin")
    == Ok("https://spa.example")

  // Plain-HTTP non-loopback Origin is rejected at preflight (403)
  let bad_preflight =
    simulate.request(http.Options, "/api/v1/posts")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "http://spa.example")
    |> dispatch
  assert bad_preflight.status == 403

  // Wrong Origin (`https://evil.example`) cannot exchange `spa_code` (and doesn't burn it!)
  let spa_wrong_origin =
    simulate.request(http.Post, "/oidc/token")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://evil.example")
    |> simulate.form_body([
      #("grant_type", "authorization_code"),
      #("client_id", spa_app.client_id),
      #("code", spa_code),
      #("redirect_uri", spa_cb),
      #("code_verifier", valid_verifier),
    ])
    |> dispatch
  assert spa_wrong_origin.status == 403
  assert response.get_header(spa_wrong_origin, "access-control-allow-origin")
    == Error(Nil)

  // Matching Origin (`https://spa.example`) exchanges `spa_code`, calls `/oidc/userinfo` & `/api/v1/posts`, and revokes
  let spa_ok_tok =
    simulate.request(http.Post, "/oidc/token")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://spa.example")
    |> simulate.form_body([
      #("grant_type", "authorization_code"),
      #("client_id", spa_app.client_id),
      #("code", spa_code),
      #("redirect_uri", spa_cb),
      #("code_verifier", valid_verifier),
    ])
    |> dispatch
  assert spa_ok_tok.status == 200
  assert response.get_header(spa_ok_tok, "access-control-allow-origin")
    == Ok("https://spa.example")
  assert response.get_header(spa_ok_tok, "vary") == Ok("Origin")
  let spa_at = decode_field(spa_ok_tok, "access_token")
  let spa_rt = decode_field(spa_ok_tok, "refresh_token")

  let spa_uinfo =
    simulate.request(http.Get, "/oidc/userinfo")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://spa.example")
    |> request.set_header("authorization", "Bearer " <> spa_at)
    |> dispatch
  assert spa_uinfo.status == 200
  assert response.get_header(spa_uinfo, "access-control-allow-origin")
    == Ok("https://spa.example")

  let spa_api_ok =
    simulate.request(http.Get, "/api/v1/posts")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://spa.example")
    |> request.set_header("authorization", "Bearer " <> spa_at)
    |> dispatch
  assert spa_api_ok.status == 200
  assert response.get_header(spa_api_ok, "access-control-allow-origin")
    == Ok("https://spa.example")

  let spa_api_evil =
    simulate.request(http.Get, "/api/v1/posts")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://evil.example")
    |> request.set_header("authorization", "Bearer " <> spa_at)
    |> dispatch
  assert spa_api_evil.status == 403
  assert response.get_header(spa_api_evil, "access-control-allow-origin")
    == Error(Nil)

  // Revoke blocked from wrong origin, succeeds from `https://spa.example`
  let revoke_evil =
    simulate.request(http.Post, "/oidc/revoke")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://evil.example")
    |> simulate.form_body([
      #("client_id", spa_app.client_id),
      #("token", spa_rt),
    ])
    |> dispatch
  assert revoke_evil.status == 403

  let revoke_ok =
    simulate.request(http.Post, "/oidc/revoke")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://spa.example")
    |> simulate.form_body([
      #("client_id", spa_app.client_id),
      #("token", spa_rt),
    ])
    |> dispatch
  assert revoke_ok.status == 200
  assert response.get_header(revoke_ok, "access-control-allow-origin")
    == Ok("https://spa.example")

  // -------------------------------------------------------------------------
  // 5. Browser MCP Client / MCP Inspector (`CIMD` Native loopback dynamic port `:6274`)
  // -------------------------------------------------------------------------
  let inspector_origin = "http://127.0.0.1:6274"
  let inspector_dyn_cb = "http://127.0.0.1:6274/oauth/callback"

  // Step A: OPTIONS /mcp preflight & unauthenticated 401 expose `WWW-Authenticate`!
  let mcp_opt =
    simulate.request(http.Options, "/mcp")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", inspector_origin)
    |> dispatch
  assert mcp_opt.status == 204
  assert response.get_header(mcp_opt, "access-control-allow-origin")
    == Ok(inspector_origin)

  let mcp_401 =
    simulate.request(http.Post, "/mcp")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", inspector_origin)
    |> simulate.string_body(
      "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}",
    )
    |> request.set_header("content-type", "application/json")
    |> dispatch
  assert mcp_401.status == 401
  assert response.get_header(mcp_401, "access-control-allow-origin")
    == Ok(inspector_origin)
  let assert Ok(exposed) =
    response.get_header(mcp_401, "access-control-expose-headers")
  assert string.contains(exposed, "www-authenticate")

  // Step B: Authorize CIMD Native client on dynamic loopback port `:6274` & exchange via CORS
  let assert Ok(Ok(cimd_client)) =
    cimd.resolve_client(tx, fetcher, inspector_cid, fn() { Ok(Nil) })
  let mcp_res = "https://lote.example/mcp"
  let assert Ok(#(cimd_consent_id, _)) =
    grant.ensure_consent_row(tx, alice.id, cimd_client.id)
  let assert Ok(#(cimd_code, _)) =
    token.issue_authorization_code(
      tx,
      cimd_consent_id,
      set.from_list([scope.PostsRead, scope.PostsWrite]),
      mcp_res,
      inspector_dyn_cb,
      challenge,
      None,
      "Inspector/1.0",
    )

  let cimd_tok_resp =
    simulate.request(http.Post, "/oidc/token")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", inspector_origin)
    |> simulate.form_body([
      #("grant_type", "authorization_code"),
      #("client_id", inspector_cid),
      #("code", cimd_code),
      #("redirect_uri", inspector_dyn_cb),
      #("code_verifier", valid_verifier),
      #("resource", mcp_res),
    ])
    |> dispatch
  assert cimd_tok_resp.status == 200
  assert response.get_header(cimd_tok_resp, "access-control-allow-origin")
    == Ok(inspector_origin)
  let cimd_at = decode_field(cimd_tok_resp, "access_token")

  // Step C: Browser MCP call from `http://127.0.0.1:6274` succeeds with CORS;
  // from `https://other.example` is rejected with 403 JSON-RPC error!
  let mcp_ping_body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}"
  let mcp_ok =
    simulate.request(http.Post, "/mcp")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", inspector_origin)
    |> simulate.string_body(mcp_ping_body)
    |> request.set_header("content-type", "application/json")
    |> request.set_header("accept", "application/json, text/event-stream")
    |> request.set_header("authorization", "Bearer " <> cimd_at)
    |> request.set_header("mcp-protocol-version", "2025-11-25")
    |> dispatch
  assert mcp_ok.status == 200
  assert response.get_header(mcp_ok, "access-control-allow-origin")
    == Ok(inspector_origin)

  let mcp_evil =
    simulate.request(http.Post, "/mcp")
    |> request.set_scheme(http.Https)
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://other.example")
    |> simulate.string_body(mcp_ping_body)
    |> request.set_header("content-type", "application/json")
    |> request.set_header("accept", "application/json, text/event-stream")
    |> request.set_header("authorization", "Bearer " <> cimd_at)
    |> request.set_header("mcp-protocol-version", "2025-11-25")
    |> dispatch
  assert mcp_evil.status == 403
  assert response.get_header(mcp_evil, "access-control-allow-origin")
    == Error(Nil)
}

fn decode_field(resp: wisp.Response, key: String) -> String {
  let assert Ok(val) =
    json.parse(simulate.read_body(resp), decode.at([key], decode.string))
  val
}
