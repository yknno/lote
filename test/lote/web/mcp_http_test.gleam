import gleam/bit_array
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/set
import gleam/string
import gleam/uri
import lote/auth.{type Auth, Auth, Password}
import lote/auth/session
import lote/auth/user
import lote/db/post_repo
import lote/oidc.{type Oidc}
import lote/oidc/client
import lote/oidc/grant
import lote/oidc/jwt
import lote/oidc/scope.{type Scope}
import lote/oidc/token
import lote/rate_limit.{type Limiter}
import lote/realtime/pubsub.{type PubSub}
import lote/test_helper
import lote/web/components/timeline
import lote/web/csrf
import lote/web/mcp/handler as mcp_handler
import lote/web/oidc/discovery_handler
import lote/web/router
import pog
import wisp
import wisp/simulate

const test_secret =
  "mcp_http_test_secret_key_base_0123456789abcdefghijklmnopqrstuvwxyz"

const root_issuer = "https://lote.example"

const valid_pkce_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

fn setup_env(
  tx: pog.Connection,
  issuer: String,
  limiter: Limiter,
) -> #(
  Auth,
  Oidc,
  PubSub(timeline.PostEvent),
  fn(wisp.Request) -> wisp.Response,
) {
  let assert Ok(session_revocations) = pubsub.start()
  let assert Ok(grant_revocations) = pubsub.start()
  let assert Ok(post_pubsub) = pubsub.start()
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
    oidc.new_with_keyring(tx, issuer, keyring, grant_revocations, limiter)

  let dispatch = fn(req: wisp.Request) {
    router.handle_request_with_oidc(
      req,
      auth_ctx,
      oidc_ctx,
      post_pubsub,
      "198.51.100.42",
    )
  }

  #(auth_ctx, oidc_ctx, post_pubsub, dispatch)
}

fn mint_oauth_token(
  oidc_ctx: Oidc,
  owner_id: Int,
  scopes: List(Scope),
  resource: Option(String),
) -> String {
  let scope_set = set.from_list(scopes)
  let redirect_uri = "http://127.0.0.1:54321/callback"
  let assert Ok(#(app, _)) =
    client.create_app(
      oidc_ctx.db,
      owner_id,
      "Test MCP Client",
      False,
      client.Public,
      client.Native,
      [redirect_uri],
      scope_set,
    )

  let assert Ok(#(consent_id, _, _)) =
    grant.upsert_consent(oidc_ctx.db, owner_id, app.id, scope_set)

  let assert Ok(audience) = token.normalize_audience(resource, oidc_ctx.issuer)
  let challenge = token.compute_pkce_s256_challenge(valid_pkce_verifier)
  let assert Ok(#(raw_code, _grant_pub_id)) =
    token.issue_authorization_code(
      oidc_ctx.db,
      consent_id,
      scope_set,
      audience,
      redirect_uri,
      challenge,
      None,
      "mcp-test/1.0",
    )

  let assert Ok(issued) =
    token.exchange_authorization_code(
      oidc_ctx,
      app,
      raw_code,
      redirect_uri,
      valid_pkce_verifier,
      resource,
    )

  issued.access_token
}

fn mint_bot_token(
  oidc_ctx: Oidc,
  owner_id: Int,
  scopes: List(Scope),
  resource: Option(String),
) -> String {
  let scope_set = set.from_list(scopes)
  let assert Ok(created_bot) =
    client.create_subordinate_bot(
      oidc_ctx.db,
      owner_id,
      "Test MCP Bot",
      scope_set,
      "default",
      None,
    )

  let assert Ok(issued) =
    token.issue_client_credentials(
      oidc_ctx,
      created_bot.client.client_id,
      created_bot.secret.secret,
      Some(scope_set),
      resource,
      "mcp-bot/1.0",
    )

  issued.access_token
}

fn modern_meta() -> json.Json {
  json.object([
    #(
      "io.modelcontextprotocol/protocolVersion",
      json.string(mcp_handler.modern_protocol_version),
    ),
    #("io.modelcontextprotocol/clientCapabilities", json.object([])),
    #(
      "io.modelcontextprotocol/clientInfo",
      json.object([
        #("name", json.string("lote-test-client")),
        #("version", json.string("1.0.0")),
      ]),
    ),
  ])
}

fn post_mcp_modern(
  path: String,
  access_token: String,
  id_json: json.Json,
  method: String,
  mcp_name_header: Option(String),
  extra_params: List(#(String, json.Json)),
) -> wisp.Request {
  let params = [#("_meta", modern_meta()), ..extra_params]
  let payload =
    json.object([
      #("jsonrpc", json.string("2.0")),
      #("id", id_json),
      #("method", json.string(method)),
      #("params", json.object(params)),
    ])
    |> json.to_string

  let req =
    simulate.request(http.Post, path)
    |> simulate.string_body(payload)
    |> request.set_header("content-type", "application/json")
    |> request.set_header("accept", "application/json, text/event-stream")
    |> request.set_header("authorization", "Bearer " <> access_token)
    |> request.set_header(
      "mcp-protocol-version",
      mcp_handler.modern_protocol_version,
    )
    |> request.set_header("mcp-method", method)

  case mcp_name_header {
    None -> req
    Some(name_val) -> request.set_header(req, "mcp-name", name_val)
  }
}

fn decode_error_code(resp: wisp.Response) -> Int {
  let assert Ok(code) =
    json.parse(
      simulate.read_body(resp),
      decode.at(["error", "code"], decode.int),
    )
  code
}

// ---------------------------------------------------------------------------
// 1. Discovery, Audience Isolation & Transport Security Tests
// ---------------------------------------------------------------------------

pub fn mcp_discovery_and_audience_isolation_test() {
  use tx <- test_helper.with_db
  let #(_auth_ctx, oidc_ctx, _post_pubsub, dispatch) =
    setup_env(tx, root_issuer, rate_limit.disabled())
  let assert Ok(alice) = user.create(tx, "AliceMcp")

  let expected_prm_url =
    "https://lote.example/.well-known/oauth-protected-resource/mcp"
  assert discovery_handler.mcp_resource_metadata_url(root_issuer)
    == expected_prm_url

  // Unauthenticated POST /mcp challenges with MCP-specific resource_metadata URL
  let unauth_resp =
    simulate.request(http.Post, "/mcp")
    |> simulate.string_body("{}")
    |> request.set_header("content-type", "application/json")
    |> dispatch
  assert unauth_resp.status == 401
  assert response.get_header(unauth_resp, "www-authenticate")
    == Ok(
      "Bearer realm=\"lote\", resource_metadata=\"" <> expected_prm_url <> "\"",
    )

  // GET /.well-known/oauth-protected-resource/mcp advertises MCP resource & scopes
  let prm_resp =
    dispatch(simulate.request(
      http.Get,
      "/.well-known/oauth-protected-resource/mcp",
    ))
  assert prm_resp.status == 200
  assert response.get_header(prm_resp, "access-control-allow-origin") == Ok("*")

  let prm_decoder = {
    use resource <- decode.field("resource", decode.string)
    use auth_servers <- decode.field(
      "authorization_servers",
      decode.list(decode.string),
    )
    use scopes <- decode.field("scopes_supported", decode.list(decode.string))
    decode.success(#(resource, auth_servers, scopes))
  }
  assert json.parse(simulate.read_body(prm_resp), prm_decoder)
    == Ok(
      #("https://lote.example/mcp", [root_issuer], [
        "posts:read",
        "posts:write",
        "posts:delete",
      ]),
    )

  // Audience 1: Token explicitly bound to `https://lote.example/mcp` works on
  // `/mcp` AND is rejected on `/api/v1/posts`
  let mcp_bound_token =
    mint_oauth_token(
      oidc_ctx,
      alice.id,
      [scope.PostsRead],
      Some("https://lote.example/mcp"),
    )

  let discover_ok =
    post_mcp_modern(
      "/mcp",
      mcp_bound_token,
      json.string("disc-1"),
      "server/discover",
      None,
      [],
    )
    |> dispatch
  assert discover_ok.status == 200

  let api_replay =
    simulate.request(http.Get, "/api/v1/posts")
    |> request.set_header("authorization", "Bearer " <> mcp_bound_token)
    |> dispatch
  assert api_replay.status == 401

  // Audience 2: Token bound to an external resource is rejected on `/mcp`
  let foreign_token =
    mint_oauth_token(
      oidc_ctx,
      alice.id,
      [scope.PostsRead],
      Some("https://foreign.example/mcp"),
    )
  let foreign_resp =
    post_mcp_modern(
      "/mcp",
      foreign_token,
      json.int(1),
      "server/discover",
      None,
      [],
    )
    |> dispatch
  assert foreign_resp.status == 401
  assert response.get_header(foreign_resp, "www-authenticate")
    == Ok(
      "Bearer realm=\"lote\", error=\"invalid_token\", resource_metadata=\""
      <> expected_prm_url
      <> "\"",
    )

  // Audience 3: Subordinate bot token with default issuer audience works on `/mcp`
  let bot_default_token =
    mint_bot_token(oidc_ctx, alice.id, [scope.PostsRead], None)
  let bot_ok =
    post_mcp_modern(
      "/mcp",
      bot_default_token,
      json.int(2),
      "server/discover",
      None,
      [],
    )
    |> dispatch
  assert bot_ok.status == 200
}

pub fn mcp_subpath_issuer_discovery_and_routing_test() {
  use tx <- test_helper.with_db
  let sub_issuer = "https://lote.example:8443/idp"
  let #(_auth_ctx, oidc_ctx, _post_pubsub, dispatch) =
    setup_env(tx, sub_issuer, rate_limit.disabled())
  let assert Ok(alice) = user.create(tx, "AliceSubpathMcp")

  let expected_prm =
    "https://lote.example:8443/.well-known/oauth-protected-resource/idp/mcp"

  let unauth = dispatch(simulate.request(http.Post, "/idp/mcp"))
  assert unauth.status == 401
  assert response.get_header(unauth, "www-authenticate")
    == Ok("Bearer realm=\"lote\", resource_metadata=\"" <> expected_prm <> "\"")

  let prm_inserted =
    dispatch(simulate.request(
      http.Get,
      "/.well-known/oauth-protected-resource/idp/mcp",
    ))
  assert prm_inserted.status == 200

  let prm_prefixed =
    dispatch(simulate.request(
      http.Get,
      "/idp/.well-known/oauth-protected-resource/mcp",
    ))
  assert prm_prefixed.status == 200

  let res_decoder = decode.at(["resource"], decode.string)
  assert json.parse(simulate.read_body(prm_inserted), res_decoder)
    == Ok("https://lote.example:8443/idp/mcp")
  assert json.parse(simulate.read_body(prm_prefixed), res_decoder)
    == Ok("https://lote.example:8443/idp/mcp")

  let tok =
    mint_oauth_token(
      oidc_ctx,
      alice.id,
      [scope.PostsRead],
      Some("https://lote.example:8443/idp/mcp"),
    )
  let ok_resp =
    post_mcp_modern("/idp/mcp", tok, json.int(1), "server/discover", None, [])
    |> dispatch
  assert ok_resp.status == 200
}

pub fn mcp_origin_guard_cookie_stripping_and_http_envelope_test() {
  use tx <- test_helper.with_db
  let #(auth_ctx, oidc_ctx, _post_pubsub, dispatch) =
    setup_env(tx, root_issuer, rate_limit.disabled())
  let assert Ok(alice) = user.create(tx, "AliceOrigin")
  let tok =
    mint_oauth_token(
      oidc_ctx,
      alice.id,
      [scope.PostsRead],
      Some("https://lote.example/mcp"),
    )

  // Browser session cookies are stripped on /mcp and never grant access
  let cookie_probe_req = simulate.browser_request(http.Get, "/")
  let assert Ok(cookie_carrier) =
    session.create(
      wisp.response(200),
      cookie_probe_req,
      tx,
      auth_ctx.secret_key_base,
      user.AuthUser(id: alice.id, name: alice.name),
    )
  let cookie_only_mcp =
    simulate.browser_request(http.Post, "/mcp")
    |> simulate.session(cookie_probe_req, cookie_carrier)
    |> simulate.string_body(
      "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}",
    )
    |> request.set_header("content-type", "application/json")
    |> dispatch
  assert cookie_only_mcp.status == 401

  // Cross-origin Origin header -> 403 Forbidden with JSON-RPC error omitting `id`
  let cross_origin =
    post_mcp_modern("/mcp", tok, json.int(1), "server/discover", None, [])
    |> request.set_header("origin", "https://evil.example")
    |> dispatch
  assert cross_origin.status == 403
  let cross_body = simulate.read_body(cross_origin)
  assert !string.contains(cross_body, "\"id\"")
  assert decode_error_code(cross_origin) == mcp_handler.error_invalid_request

  // Origin: null -> 403 Forbidden
  let null_origin =
    post_mcp_modern("/mcp", tok, json.int(1), "server/discover", None, [])
    |> request.set_header("origin", "null")
    |> dispatch
  assert null_origin.status == 403

  // DNS-rebinding attempt over plain HTTP with non-loopback Host -> 403 Forbidden
  let rebind_req =
    post_mcp_modern("/mcp", tok, json.int(1), "server/discover", None, [])
    |> request.set_scheme(http.Http)
    |> request.set_header("host", "rebind.attacker.example:8080")
    |> request.set_header("origin", "http://rebind.attacker.example:8080")
    |> dispatch
  assert rebind_req.status == 403

  // Same-origin HTTPS Origin matching Host -> 200 OK
  let same_origin =
    post_mcp_modern("/mcp", tok, json.int(1), "server/discover", None, [])
    |> request.set_header("host", "lote.example")
    |> request.set_header("origin", "https://lote.example")
    |> dispatch
  assert same_origin.status == 200

  // GET and DELETE /mcp -> 405 Method Not Allowed with Allow: POST
  let get_resp = dispatch(simulate.request(http.Get, "/mcp"))
  assert get_resp.status == 405
  assert response.get_header(get_resp, "allow") == Ok("POST")

  let del_resp = dispatch(simulate.request(http.Delete, "/mcp"))
  assert del_resp.status == 405
  assert response.get_header(del_resp, "allow") == Ok("POST")

  // Sub-route /mcp/extra -> 404
  assert dispatch(simulate.request(http.Post, "/mcp/extra")).status == 404

  // Accept header rejecting JSON -> 406 Not Acceptable
  let bad_accept =
    post_mcp_modern("/mcp", tok, json.int(1), "server/discover", None, [])
    |> request.set_header("accept", "text/plain")
    |> dispatch
  assert bad_accept.status == 406

  let q_zero_accept =
    post_mcp_modern("/mcp", tok, json.int(1), "server/discover", None, [])
    |> request.set_header("accept", "application/json;q=0, text/event-stream")
    |> dispatch
  assert q_zero_accept.status == 406

  // Wrong Content-Type -> 400 Bad Request (-32600)
  let bad_ct =
    post_mcp_modern("/mcp", tok, json.int(1), "server/discover", None, [])
    |> request.set_header("content-type", "text/plain")
    |> dispatch
  assert bad_ct.status == 400
  assert decode_error_code(bad_ct) == mcp_handler.error_invalid_request

  // Oversized body (> 65536 bytes) -> 413 Payload Too Large
  let huge = string.repeat("a", 66_000)
  let too_large =
    simulate.request(http.Post, "/mcp")
    |> simulate.string_body("{\"pad\":\"" <> huge <> "\"}")
    |> request.set_header("content-type", "application/json")
    |> request.set_header("authorization", "Bearer " <> tok)
    |> dispatch
  assert too_large.status == 413

  // Malformed JSON -> 400 Parse error (-32700)
  let bad_json =
    simulate.request(http.Post, "/mcp")
    |> simulate.string_body("{not-json")
    |> request.set_header("content-type", "application/json")
    |> request.set_header("authorization", "Bearer " <> tok)
    |> dispatch
  assert bad_json.status == 400
  assert decode_error_code(bad_json) == mcp_handler.error_parse

  // Batch array & null id -> 400 Invalid Request (-32600)
  let batch_json =
    simulate.request(http.Post, "/mcp")
    |> simulate.string_body(
      "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]",
    )
    |> request.set_header("content-type", "application/json")
    |> request.set_header("authorization", "Bearer " <> tok)
    |> dispatch
  assert batch_json.status == 400
  assert decode_error_code(batch_json) == mcp_handler.error_invalid_request

  let null_id_json =
    simulate.request(http.Post, "/mcp")
    |> simulate.string_body(
      "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}",
    )
    |> request.set_header("content-type", "application/json")
    |> request.set_header("authorization", "Bearer " <> tok)
    |> dispatch
  assert null_id_json.status == 400
  assert decode_error_code(null_id_json) == mcp_handler.error_invalid_request
}

// ---------------------------------------------------------------------------
// 2. Modern Era (2026-07-28) Header Validation & Protocol Negotiation Tests
// ---------------------------------------------------------------------------

pub fn mcp_encoded_header_sentinel_unit_test() {
  // Plain ASCII
  assert mcp_handler.decode_mcp_encoded_header("list_posts") == Ok("list_posts")

  // UTF-8 Base64 sentinel ("Hello, 世界")
  assert mcp_handler.decode_mcp_encoded_header(
      "=?base64?SGVsbG8sIOS4lueVjA==?=",
    )
    == Ok("Hello, 世界")

  // Escaped sentinel literal ("=?base64?literal?=")
  assert mcp_handler.decode_mcp_encoded_header(
      "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=",
    )
    == Ok("=?base64?literal?=")

  // Raw non-ASCII or control characters in header must be rejected
  assert mcp_handler.decode_mcp_encoded_header("Hello, 世界") == Error(Nil)
  assert mcp_handler.decode_mcp_encoded_header("bad\nline") == Error(Nil)
  assert mcp_handler.decode_mcp_encoded_header(" padded ") == Error(Nil)
  assert mcp_handler.decode_mcp_encoded_header("=?base64?not_valid_b64!?=")
    == Error(Nil)
  assert mcp_handler.decode_mcp_encoded_header("=?base64?====?=") == Error(Nil)
  assert mcp_handler.decode_mcp_encoded_header("=?base64?A===?=") == Error(Nil)
}

pub fn mcp_modern_2026_07_28_validation_and_discover_test() {
  use tx <- test_helper.with_db
  let #(_auth_ctx, oidc_ctx, _post_pubsub, dispatch) =
    setup_env(tx, root_issuer, rate_limit.disabled())
  let assert Ok(alice) = user.create(tx, "AliceModern")
  let tok =
    mint_oauth_token(
      oidc_ctx,
      alice.id,
      [scope.PostsRead],
      Some("https://lote.example/mcp"),
    )

  // 1. Valid server/discover
  let disc =
    post_mcp_modern(
      "/mcp",
      tok,
      json.string("d-1"),
      "server/discover",
      None,
      [],
    )
    |> dispatch
  assert disc.status == 200
  let disc_decoder = {
    use id <- decode.field("id", decode.string)
    use rtype <- decode.subfield(["result", "resultType"], decode.string)
    use versions <- decode.subfield(
      ["result", "supportedVersions"],
      decode.list(decode.string),
    )
    use scope_kind <- decode.subfield(["result", "cacheScope"], decode.string)
    use sname <- decode.subfield(
      ["result", "_meta", "io.modelcontextprotocol/serverInfo", "name"],
      decode.string,
    )
    decode.success(#(id, rtype, versions, scope_kind, sname))
  }
  assert json.parse(simulate.read_body(disc), disc_decoder)
    == Ok(#(
      "d-1",
      "complete",
      mcp_handler.supported_versions,
      "private",
      "lote",
    ))

  // 2. Mismatched MCP-Protocol-Version header vs _meta -> 400 (-32020)
  let ver_mismatch =
    post_mcp_modern("/mcp", tok, json.int(10), "tools/list", None, [])
    |> request.set_header("mcp-protocol-version", "2025-11-25")
    |> dispatch
  assert ver_mismatch.status == 400
  assert decode_error_code(ver_mismatch) == mcp_handler.error_header_mismatch

  // 3. Mismatched Mcp-Method header -> 400 (-32020)
  let method_mismatch =
    post_mcp_modern("/mcp", tok, json.int(11), "tools/list", None, [])
    |> request.set_header("mcp-method", "server/discover")
    |> dispatch
  assert method_mismatch.status == 400
  assert decode_error_code(method_mismatch) == mcp_handler.error_header_mismatch

  // 4. Duplicate Mcp-Method header (header smuggling) -> 400 (-32020)
  let base_req =
    post_mcp_modern("/mcp", tok, json.int(12), "tools/list", None, [])
  let smuggled_req =
    request.Request(..base_req, headers: [
      #("mcp-method", "tools/list"),
      ..base_req.headers
    ])
  let smuggled_resp = dispatch(smuggled_req)
  assert smuggled_resp.status == 400
  assert decode_error_code(smuggled_resp) == mcp_handler.error_header_mismatch

  // 5. Missing or mismatched Mcp-Name on tools/call -> 400 (-32020)
  let missing_name_hdr =
    post_mcp_modern("/mcp", tok, json.int(13), "tools/call", None, [
      #("name", json.string("list_posts")),
    ])
    |> dispatch
  assert missing_name_hdr.status == 400
  assert decode_error_code(missing_name_hdr)
    == mcp_handler.error_header_mismatch

  let wrong_name_hdr =
    post_mcp_modern(
      "/mcp",
      tok,
      json.int(14),
      "tools/call",
      Some("delete_post"),
      [#("name", json.string("list_posts"))],
    )
    |> dispatch
  assert wrong_name_hdr.status == 400
  assert decode_error_code(wrong_name_hdr) == mcp_handler.error_header_mismatch

  // Base64 sentinel-encoded Mcp-Name matching body `params.name` passes header
  // validation and reaches unknown-tool handler (-32602 on 200 OK)
  let b64_tool_name =
    "=?base64?" <> bit_array.base64_encode(<<"custom_ツール":utf8>>, True) <> "?="
  let sentinel_ok =
    post_mcp_modern(
      "/mcp",
      tok,
      json.int(15),
      "tools/call",
      Some(b64_tool_name),
      [#("name", json.string("custom_ツール"))],
    )
    |> dispatch
  assert sentinel_ok.status == 200
  assert decode_error_code(sentinel_ok) == mcp_handler.error_invalid_params

  // 6. Unsupported future protocol version -> 400 (-32022) with supported list
  let unsupported_payload =
    json.object([
      #("jsonrpc", json.string("2.0")),
      #("id", json.int(16)),
      #("method", json.string("tools/list")),
      #(
        "params",
        json.object([
          #(
            "_meta",
            json.object([
              #(
                "io.modelcontextprotocol/protocolVersion",
                json.string("2099-01-01"),
              ),
              #("io.modelcontextprotocol/clientCapabilities", json.object([])),
            ]),
          ),
        ]),
      ),
    ])
    |> json.to_string

  let unsupported_resp =
    simulate.request(http.Post, "/mcp")
    |> simulate.string_body(unsupported_payload)
    |> request.set_header("content-type", "application/json")
    |> request.set_header("authorization", "Bearer " <> tok)
    |> request.set_header("mcp-protocol-version", "2099-01-01")
    |> request.set_header("mcp-method", "tools/list")
    |> dispatch
  assert unsupported_resp.status == 400
  assert decode_error_code(unsupported_resp)
    == mcp_handler.error_unsupported_protocol_version
  let unsup_decoder = {
    use supported <- decode.subfield(
      ["error", "data", "supported"],
      decode.list(decode.string),
    )
    use requested <- decode.subfield(
      ["error", "data", "requested"],
      decode.string,
    )
    decode.success(#(supported, requested))
  }
  assert json.parse(simulate.read_body(unsupported_resp), unsup_decoder)
    == Ok(#(mcp_handler.supported_versions, "2099-01-01"))

  // 7. Unknown RPC method in 2026-07-28 -> HTTP 404 Not Found with -32601
  let unknown_rpc =
    post_mcp_modern("/mcp", tok, json.int(17), "resources/list", None, [])
    |> dispatch
  assert unknown_rpc.status == 404
  assert decode_error_code(unknown_rpc) == mcp_handler.error_method_not_found
}

// ---------------------------------------------------------------------------
// 3. Legacy Handshake Era (2025-11-25 / 2025-03-26) Compatibility Tests
// ---------------------------------------------------------------------------

pub fn mcp_legacy_handshake_era_workflow_test() {
  use tx <- test_helper.with_db
  let #(_auth_ctx, oidc_ctx, _post_pubsub, dispatch) =
    setup_env(tx, root_issuer, rate_limit.disabled())
  let assert Ok(alice) = user.create(tx, "AliceLegacy")
  let tok =
    mint_oauth_token(
      oidc_ctx,
      alice.id,
      [scope.PostsRead],
      Some("https://lote.example/mcp"),
    )

  // Step 1: initialize handshake (2025-11-25)
  let init_body =
    json.object([
      #("jsonrpc", json.string("2.0")),
      #("id", json.int(1)),
      #("method", json.string("initialize")),
      #(
        "params",
        json.object([
          #("protocolVersion", json.string("2025-11-25")),
          #("capabilities", json.object([])),
          #(
            "clientInfo",
            json.object([
              #("name", json.string("ClaudeDesktop")),
              #("version", json.string("1.2.0")),
            ]),
          ),
        ]),
      ),
    ])
    |> json.to_string

  let init_resp =
    simulate.request(http.Post, "/mcp")
    |> simulate.string_body(init_body)
    |> request.set_header("content-type", "application/json")
    |> request.set_header("authorization", "Bearer " <> tok)
    |> dispatch
  assert init_resp.status == 200
  assert response.get_header(init_resp, "mcp-session-id") == Error(Nil)
  assert json.parse(
      simulate.read_body(init_resp),
      decode.at(["result", "protocolVersion"], decode.string),
    )
    == Ok("2025-11-25")

  // Step 2: notifications/initialized -> 202 Accepted with empty body
  let notif_body =
    json.object([
      #("jsonrpc", json.string("2.0")),
      #("method", json.string("notifications/initialized")),
    ])
    |> json.to_string
  let notif_resp =
    simulate.request(http.Post, "/mcp")
    |> simulate.string_body(notif_body)
    |> request.set_header("content-type", "application/json")
    |> request.set_header("authorization", "Bearer " <> tok)
    |> request.set_header("mcp-protocol-version", "2025-11-25")
    |> dispatch
  assert notif_resp.status == 202
  assert simulate.read_body(notif_resp) == ""

  // Step 3: ping -> 200 OK {}
  let ping_resp =
    simulate.request(http.Post, "/mcp")
    |> simulate.string_body(
      "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}",
    )
    |> request.set_header("content-type", "application/json")
    |> request.set_header("authorization", "Bearer " <> tok)
    |> request.set_header("mcp-protocol-version", "2025-11-25")
    |> request.set_header("mcp-session-id", "ignored-client-session")
    |> dispatch
  assert ping_resp.status == 200
  assert response.get_header(ping_resp, "mcp-session-id") == Error(Nil)

  // Step 4: tools/list in 2025-11-25 vs headerless 2025-03-26
  let list_2025_11 =
    simulate.request(http.Post, "/mcp")
    |> simulate.string_body(
      "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}",
    )
    |> request.set_header("content-type", "application/json")
    |> request.set_header("authorization", "Bearer " <> tok)
    |> request.set_header("mcp-protocol-version", "2025-11-25")
    |> dispatch
  assert list_2025_11.status == 200
  let body_2025_11 = simulate.read_body(list_2025_11)
  assert string.contains(body_2025_11, "\"outputSchema\"")
  assert !string.contains(body_2025_11, "\"resultType\"")

  let list_2025_03 =
    simulate.request(http.Post, "/mcp")
    |> simulate.string_body(
      "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\"}",
    )
    |> request.set_header("content-type", "application/json")
    |> request.set_header("authorization", "Bearer " <> tok)
    |> dispatch
  assert list_2025_03.status == 200
  let body_2025_03 = simulate.read_body(list_2025_03)
  assert !string.contains(body_2025_03, "\"outputSchema\"")

  // Unknown method in legacy era -> 200 OK with -32601
  let legacy_unknown =
    simulate.request(http.Post, "/mcp")
    |> simulate.string_body(
      "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"resources/list\"}",
    )
    |> request.set_header("content-type", "application/json")
    |> request.set_header("authorization", "Bearer " <> tok)
    |> request.set_header("mcp-protocol-version", "2025-11-25")
    |> dispatch
  assert legacy_unknown.status == 200
  assert decode_error_code(legacy_unknown) == mcp_handler.error_method_not_found
}

// ---------------------------------------------------------------------------
// 4. Tools End-to-End, Step-up Scope Challenges, Ownership, PubSub & Rate Limit
// ---------------------------------------------------------------------------

pub fn mcp_tools_crud_step_up_scope_pubsub_and_ownership_test() {
  use tx <- test_helper.with_db
  let #(_auth_ctx, oidc_ctx, post_pubsub, dispatch) =
    setup_env(tx, root_issuer, rate_limit.disabled())

  let post_events = process.new_subject()
  pubsub.subscribe(post_pubsub, post_events)

  let assert Ok(alice) = user.create(tx, "AliceAuthor")
  let assert Ok(bob) = user.create(tx, "BobOther")
  let assert Ok(bob_post) = post_repo.create(tx, bob.id, "Bob's own post")

  // Read-only token triggers HTTP 403 WWW-Authenticate insufficient_scope on
  // `create_post` and `delete_post` for MCP Step-up Authorization
  let read_only_tok =
    mint_oauth_token(
      oidc_ctx,
      alice.id,
      [scope.PostsRead],
      Some("https://lote.example/mcp"),
    )

  let create_denied =
    post_mcp_modern(
      "/mcp",
      read_only_tok,
      json.int(1),
      "tools/call",
      Some("create_post"),
      [
        #("name", json.string("create_post")),
        #("arguments", json.object([#("body", json.string("blocked"))])),
      ],
    )
    |> dispatch
  assert create_denied.status == 403
  assert response.get_header(create_denied, "www-authenticate")
    == Ok(
      "Bearer realm=\"lote\", error=\"insufficient_scope\", scope=\"posts:write\", resource_metadata=\"https://lote.example/.well-known/oauth-protected-resource/mcp\"",
    )

  let delete_denied =
    post_mcp_modern(
      "/mcp",
      read_only_tok,
      json.int(2),
      "tools/call",
      Some("delete_post"),
      [
        #("name", json.string("delete_post")),
        #("arguments", json.object([#("id", json.string(bob_post.id))])),
      ],
    )
    |> dispatch
  assert delete_denied.status == 403
  let assert Ok(del_www) =
    response.get_header(delete_denied, "www-authenticate")
  assert string.contains(del_www, "scope=\"posts:delete\"")

  // Full-scope token for Alice
  let full_tok =
    mint_oauth_token(
      oidc_ctx,
      alice.id,
      [scope.PostsRead, scope.PostsWrite, scope.PostsDelete],
      Some("https://lote.example/mcp"),
    )

  // 1. tools/list returns all 4 tools in deterministic order
  let list_tools_resp =
    post_mcp_modern("/mcp", full_tok, json.int(3), "tools/list", None, [])
    |> dispatch
  assert list_tools_resp.status == 200
  let tool_names_decoder =
    decode.at(
      ["result", "tools"],
      decode.list(decode.at(["name"], decode.string)),
    )
  assert json.parse(simulate.read_body(list_tools_resp), tool_names_decoder)
    == Ok(["list_posts", "get_post", "create_post", "delete_post", "get_me"])

  // 2. create_post publishes post attributed to Alice and broadcasts PubSub
  let create_resp =
    post_mcp_modern(
      "/mcp",
      full_tok,
      json.int(4),
      "tools/call",
      Some("create_post"),
      [
        #("name", json.string("create_post")),
        #(
          "arguments",
          json.object([#("body", json.string("  Hello from MCP!  "))]),
        ),
      ],
    )
    |> dispatch
  assert create_resp.status == 200
  let created_decoder = {
    use is_err <- decode.subfield(["result", "isError"], decode.bool)
    use post_id <- decode.subfield(
      ["result", "structuredContent", "post", "id"],
      decode.string,
    )
    use author <- decode.subfield(
      ["result", "structuredContent", "post", "author_name"],
      decode.string,
    )
    use body <- decode.subfield(
      ["result", "structuredContent", "post", "body"],
      decode.string,
    )
    decode.success(#(is_err, post_id, author, body))
  }
  let assert Ok(#(False, alice_post_id, "AliceAuthor", "Hello from MCP!")) =
    json.parse(simulate.read_body(create_resp), created_decoder)

  let assert Ok(timeline.Created(pub_post)) =
    process.receive(post_events, within: 500)
  assert pub_post.id == alice_post_id
  assert pub_post.body == "Hello from MCP!"

  // 3. get_post fetches Alice's post; missing UUID returns isError: true
  let get_resp =
    post_mcp_modern(
      "/mcp",
      full_tok,
      json.int(5),
      "tools/call",
      Some("get_post"),
      [
        #("name", json.string("get_post")),
        #("arguments", json.object([#("id", json.string(alice_post_id))])),
      ],
    )
    |> dispatch
  assert get_resp.status == 200
  assert json.parse(
      simulate.read_body(get_resp),
      decode.at(["result", "structuredContent", "post", "body"], decode.string),
    )
    == Ok("Hello from MCP!")

  let get_missing =
    post_mcp_modern(
      "/mcp",
      full_tok,
      json.int(6),
      "tools/call",
      Some("get_post"),
      [
        #("name", json.string("get_post")),
        #(
          "arguments",
          json.object([
            #("id", json.string("018f0000-0000-7000-8000-000000000000")),
          ]),
        ),
      ],
    )
    |> dispatch
  assert get_missing.status == 200
  assert json.parse(
      simulate.read_body(get_missing),
      decode.at(["result", "isError"], decode.bool),
    )
    == Ok(True)

  // 4. list_posts supports limit and cursor pagination
  let list_posts_resp =
    post_mcp_modern(
      "/mcp",
      full_tok,
      json.int(7),
      "tools/call",
      Some("list_posts"),
      [
        #("name", json.string("list_posts")),
        #("arguments", json.object([#("limit", json.int(1))])),
      ],
    )
    |> dispatch
  assert list_posts_resp.status == 200
  let ids_decoder =
    decode.at(
      ["result", "structuredContent", "posts"],
      decode.list(decode.at(["id"], decode.string)),
    )
  assert json.parse(simulate.read_body(list_posts_resp), ids_decoder)
    == Ok([alice_post_id])

  let older_resp =
    post_mcp_modern(
      "/mcp",
      full_tok,
      json.int(8),
      "tools/call",
      Some("list_posts"),
      [
        #("name", json.string("list_posts")),
        #("arguments", json.object([#("before", json.string(alice_post_id))])),
      ],
    )
    |> dispatch
  assert json.parse(simulate.read_body(older_resp), ids_decoder)
    == Ok([bob_post.id])

  // 5. Validation errors return Tool Execution Error (isError: true)
  let empty_body_resp =
    post_mcp_modern(
      "/mcp",
      full_tok,
      json.int(9),
      "tools/call",
      Some("create_post"),
      [
        #("name", json.string("create_post")),
        #("arguments", json.object([#("body", json.string("   "))])),
      ],
    )
    |> dispatch
  assert json.parse(
      simulate.read_body(empty_body_resp),
      decode.at(["result", "isError"], decode.bool),
    )
    == Ok(True)

  let both_cursors_resp =
    post_mcp_modern(
      "/mcp",
      full_tok,
      json.int(10),
      "tools/call",
      Some("list_posts"),
      [
        #("name", json.string("list_posts")),
        #(
          "arguments",
          json.object([
            #("before", json.string(alice_post_id)),
            #("after", json.string(bob_post.id)),
          ]),
        ),
      ],
    )
    |> dispatch
  assert json.parse(
      simulate.read_body(both_cursors_resp),
      decode.at(["result", "isError"], decode.bool),
    )
    == Ok(True)

  // 6. Ownership: Alice cannot delete Bob's post
  let cross_delete =
    post_mcp_modern(
      "/mcp",
      full_tok,
      json.int(11),
      "tools/call",
      Some("delete_post"),
      [
        #("name", json.string("delete_post")),
        #("arguments", json.object([#("id", json.string(bob_post.id))])),
      ],
    )
    |> dispatch
  assert json.parse(
      simulate.read_body(cross_delete),
      decode.at(["result", "isError"], decode.bool),
    )
    == Ok(True)
  assert post_repo.find_by_id(tx, bob_post.id) != Ok(None)

  // 7. Alice deletes her own post -> succeeds & broadcasts timeline.Deleted
  let self_delete =
    post_mcp_modern(
      "/mcp",
      full_tok,
      json.int(12),
      "tools/call",
      Some("delete_post"),
      [
        #("name", json.string("delete_post")),
        #("arguments", json.object([#("id", json.string(alice_post_id))])),
      ],
    )
    |> dispatch
  assert self_delete.status == 200
  assert json.parse(
      simulate.read_body(self_delete),
      decode.at(["result", "structuredContent", "deleted"], decode.bool),
    )
    == Ok(True)
  let assert Ok(timeline.Deleted(deleted_id)) =
    process.receive(post_events, within: 500)
  assert deleted_id == alice_post_id
  assert post_repo.find_by_id(tx, alice_post_id) == Ok(None)
}

pub fn mcp_rate_limiting_enforced_with_headers_test() {
  use tx <- test_helper.with_db
  let assert Ok(limiter) = rate_limit.start_memory(test_secret)
  let #(_auth_ctx, oidc_ctx, _post_pubsub, dispatch) =
    setup_env(tx, root_issuer, limiter)

  let assert Ok(alice) = user.create(tx, "AliceRateLimited")
  let tok =
    mint_bot_token(
      oidc_ctx,
      alice.id,
      [scope.PostsWrite],
      Some("https://lote.example/mcp"),
    )

  // `post_create_client_policy` has burst = 3; first 3 calls pass, 4th gets 429
  let call_create = fn(idx: Int) {
    post_mcp_modern(
      "/mcp",
      tok,
      json.int(idx),
      "tools/call",
      Some("create_post"),
      [
        #("name", json.string("create_post")),
        #("arguments", json.object([#("body", json.string("burst check"))])),
      ],
    )
    |> dispatch
  }

  let r1 = call_create(1)
  assert r1.status == 200
  assert response.get_header(r1, "ratelimit-limit") == Ok("6")

  assert call_create(2).status == 200
  assert call_create(3).status == 200

  let r4 = call_create(4)
  assert r4.status == 429
  assert response.get_header(r4, "ratelimit-remaining") == Ok("0")
  assert response.get_header(r4, "retry-after") != Error(Nil)
}

pub fn mcp_end_to_end_oauth_discovery_and_step_up_wire_flow_test() {
  use tx <- test_helper.with_db
  let #(auth_ctx, _oidc_ctx, _post_pubsub, dispatch) =
    setup_env(tx, root_issuer, rate_limit.disabled())
  let assert Ok(alice) = user.create(tx, "AliceWireMcp")

  let redirect_uri = "http://127.0.0.1:44123/oauth/callback"
  let assert Ok(#(app, _)) =
    client.create_app(
      tx,
      alice.id,
      "Inspector MCP",
      False,
      client.Public,
      client.Native,
      [redirect_uri],
      set.from_list([scope.PostsRead, scope.PostsWrite]),
    )

  // Step 1: Unauthenticated MCP call -> 401 WWW-Authenticate with resource_metadata
  let initial_401 = dispatch(simulate.request(http.Post, "/mcp"))
  assert initial_401.status == 401
  let assert Ok(www_401) = response.get_header(initial_401, "www-authenticate")
  assert www_401
    == "Bearer realm=\"lote\", resource_metadata=\"https://lote.example/.well-known/oauth-protected-resource/mcp\""

  // Step 2: Fetch Protected Resource Metadata & Authorization Server Metadata
  let prm =
    dispatch(simulate.request(
      http.Get,
      "/.well-known/oauth-protected-resource/mcp",
    ))
  assert prm.status == 200
  let assert Ok(mcp_resource) =
    json.parse(simulate.read_body(prm), decode.at(["resource"], decode.string))
  assert mcp_resource == "https://lote.example/mcp"

  let asm =
    dispatch(simulate.request(
      http.Get,
      "/.well-known/oauth-authorization-server",
    ))
  assert asm.status == 200

  // Step 3: Browser login session for Alice + initial read-only OAuth consent
  let browser_init = simulate.browser_request(http.Get, "/")
  let assert Ok(login_carrier) =
    session.create(
      wisp.response(200),
      browser_init,
      tx,
      auth_ctx.secret_key_base,
      user.AuthUser(id: alice.id, name: alice.name),
    )

  let challenge = token.compute_pkce_s256_challenge(valid_pkce_verifier)
  let authz_query =
    uri.query_to_string([
      #("response_type", "code"),
      #("client_id", app.client_id),
      #("redirect_uri", redirect_uri),
      #("scope", "posts:read"),
      #("code_challenge", challenge),
      #("code_challenge_method", "S256"),
      #("state", "st-read"),
      #("resource", mcp_resource),
    ])

  let get_consent =
    simulate.browser_request(http.Get, "/oidc/authorize?" <> authz_query)
    |> simulate.session(browser_init, login_carrier)
  let consent_page = dispatch(get_consent)
  assert consent_page.status == 200

  let csrf_token = extract_csrf_from_html(simulate.read_body(consent_page))
  let approve_read =
    simulate.browser_request(http.Post, "/oidc/authorize")
    |> simulate.session(get_consent, consent_page)
    |> simulate.form_body([
      #(csrf.form_field_name, csrf_token),
      #("decision", "approve"),
      #("response_type", "code"),
      #("client_id", app.client_id),
      #("redirect_uri", redirect_uri),
      #("scope", "posts:read"),
      #("code_challenge", challenge),
      #("code_challenge_method", "S256"),
      #("state", "st-read"),
      #("resource", mcp_resource),
    ])
    |> dispatch
  assert approve_read.status == 303
  let code_read = extract_code_from_redirect(approve_read)

  // Step 4: Redeem authorization code with RFC 8707 `resource`
  let tok_resp_1 =
    simulate.request(http.Post, "/oidc/token")
    |> simulate.form_body([
      #("grant_type", "authorization_code"),
      #("client_id", app.client_id),
      #("code", code_read),
      #("redirect_uri", redirect_uri),
      #("code_verifier", valid_pkce_verifier),
      #("resource", mcp_resource),
    ])
    |> dispatch
  assert tok_resp_1.status == 200
  let assert Ok(read_token) =
    json.parse(
      simulate.read_body(tok_resp_1),
      decode.at(["access_token"], decode.string),
    )

  // Step 5: `list_posts` succeeds, `create_post` challenges 403 `posts:write`
  let list_ok =
    post_mcp_modern(
      "/mcp",
      read_token,
      json.int(1),
      "tools/call",
      Some("list_posts"),
      [#("name", json.string("list_posts"))],
    )
    |> dispatch
  assert list_ok.status == 200

  let step_up_403 =
    post_mcp_modern(
      "/mcp",
      read_token,
      json.int(2),
      "tools/call",
      Some("create_post"),
      [
        #("name", json.string("create_post")),
        #("arguments", json.object([#("body", json.string("via step-up"))])),
      ],
    )
    |> dispatch
  assert step_up_403.status == 403
  let assert Ok(www_403) = response.get_header(step_up_403, "www-authenticate")
  assert string.contains(www_403, "error=\"insufficient_scope\"")
  assert string.contains(www_403, "scope=\"posts:write\"")

  // Step 6: Client performs Step-up Authorization requesting `posts:read posts:write`
  let step_up_query =
    uri.query_to_string([
      #("response_type", "code"),
      #("client_id", app.client_id),
      #("redirect_uri", redirect_uri),
      #("scope", "posts:read posts:write"),
      #("code_challenge", challenge),
      #("code_challenge_method", "S256"),
      #("state", "st-write"),
      #("resource", mcp_resource),
    ])
  let get_step_up =
    simulate.browser_request(http.Get, "/oidc/authorize?" <> step_up_query)
    |> simulate.session(get_consent, consent_page)
  let step_up_page = dispatch(get_step_up)
  assert step_up_page.status == 200

  let csrf_token_2 = extract_csrf_from_html(simulate.read_body(step_up_page))
  let approve_write =
    simulate.browser_request(http.Post, "/oidc/authorize")
    |> simulate.session(get_step_up, step_up_page)
    |> simulate.form_body([
      #(csrf.form_field_name, csrf_token_2),
      #("decision", "approve"),
      #("response_type", "code"),
      #("client_id", app.client_id),
      #("redirect_uri", redirect_uri),
      #("scope", "posts:read posts:write"),
      #("code_challenge", challenge),
      #("code_challenge_method", "S256"),
      #("state", "st-write"),
      #("resource", mcp_resource),
    ])
    |> dispatch
  assert approve_write.status == 303
  let code_write = extract_code_from_redirect(approve_write)

  let tok_resp_2 =
    simulate.request(http.Post, "/oidc/token")
    |> simulate.form_body([
      #("grant_type", "authorization_code"),
      #("client_id", app.client_id),
      #("code", code_write),
      #("redirect_uri", redirect_uri),
      #("code_verifier", valid_pkce_verifier),
      #("resource", mcp_resource),
    ])
    |> dispatch
  assert tok_resp_2.status == 200
  let assert Ok(write_token) =
    json.parse(
      simulate.read_body(tok_resp_2),
      decode.at(["access_token"], decode.string),
    )

  // Step 7: Retried `create_post` over `/mcp` now succeeds!
  let create_ok =
    post_mcp_modern(
      "/mcp",
      write_token,
      json.int(3),
      "tools/call",
      Some("create_post"),
      [
        #("name", json.string("create_post")),
        #("arguments", json.object([#("body", json.string("via step-up"))])),
      ],
    )
    |> dispatch
  assert create_ok.status == 200
  assert json.parse(
      simulate.read_body(create_ok),
      decode.at(["result", "structuredContent", "post", "body"], decode.string),
    )
    == Ok("via step-up")
}

fn extract_csrf_from_html(html_body: String) -> String {
  let needle = "name=\"" <> csrf.form_field_name <> "\""
  let assert Ok(#(before, after)) = string.split_once(html_body, needle)
  let tag_start = case string.split(before, "<") {
    [] -> ""
    parts -> {
      let assert Ok(last) = list.last(parts)
      last
    }
  }
  let assert Ok(#(tag_end, _)) = string.split_once(after, ">")
  let tag = tag_start <> needle <> tag_end
  let assert Ok(#(_, rest)) = string.split_once(tag, "value=\"")
  let assert Ok(#(val, _)) = string.split_once(rest, "\"")
  val
}

fn extract_code_from_redirect(resp: wisp.Response) -> String {
  let assert Ok(loc) = response.get_header(resp, "location")
  let assert Ok(parsed) = uri.parse(loc)
  let assert Some(raw_q) = parsed.query
  let assert Ok(params) = uri.parse_query(raw_q)
  let assert Ok(code) = list.key_find(params, "code")
  code
}
