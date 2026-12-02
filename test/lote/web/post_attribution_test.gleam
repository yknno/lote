import gleam/dynamic/decode
import gleam/http
import gleam/http/request
import gleam/json
import gleam/option.{type Option, None, Some}
import gleam/set
import gleam/string
import lote/auth.{Auth, Password}
import lote/auth/user
import lote/db/post_repo.{PostVia, ViaApp, ViaBot, ViaMcp}
import lote/oidc.{type Oidc}
import lote/oidc/cimd
import lote/oidc/cleanup
import lote/oidc/client
import lote/oidc/grant
import lote/oidc/jwt
import lote/oidc/scope
import lote/oidc/token
import lote/rate_limit
import lote/realtime/pubsub
import lote/test_helper
import lote/web/components/timeline
import lote/web/router
import lustre/element
import pog
import wisp
import wisp/simulate

const test_secret =
  "post_attribution_test_secret_key_base_0123456789abcdefghijkl"

const test_issuer = "https://lote.example"

const valid_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

pub fn post_attribution_badges_privacy_and_cimd_gc_survival_test() {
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

  let cimd_cid = "https://agent.example/oauth/client.json"
  let cimd_cb = "http://127.0.0.1:51200/cb"
  let cimd_doc =
    json.object([
      #("client_id", json.string(cimd_cid)),
      // Self-asserted name attempts to spoof "Web"; attribution must use verified domain!
      #("client_name", json.string("Web")),
      #("application_type", json.string("native")),
      #("redirect_uris", json.array([cimd_cb], json.string)),
      #("token_endpoint_auth_method", json.string("none")),
      #("scope", json.string("posts:read posts:write")),
    ])
    |> json.to_string

  let fetcher = fn(_url) {
    Ok(
      cimd.FetchResponse(
        status: 200,
        content_type: "application/json",
        cache_control: Some("max-age=60"),
        body: <<cimd_doc:utf8>>,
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
      "198.51.100.99",
    )
  }

  let assert Ok(alice) = user.create(tx, "AliceProvenance")
  let rw_scopes = set.from_list([scope.PostsRead, scope.PostsWrite])

  // 1. Direct Web post -> via is None (unmarked on HTML, `"via": null` in JSON)
  let assert Ok(web_post) = post_repo.create(tx, alice.id, "Typed on Web")
  assert web_post.via == None

  let web_page = dispatch(simulate.request(http.Get, "/posts/" <> web_post.id))
  assert web_page.status == 200
  let web_html = simulate.read_body(web_page)
  assert !string.contains(web_html, ">bot<")
  assert !string.contains(web_html, ">app<")
  assert !string.contains(web_html, ">mcp<")

  // 2. Subordinate Bot (`Private`) via `/api/v1/posts` -> `[bot]` only, secret bot name NOT leaked
  let assert Ok(bot) =
    client.create_subordinate_bot(
      tx,
      alice.id,
      "SecretInternalCronBot",
      rw_scopes,
      "cron-key",
      None,
    )
  let assert Ok(bot_tok) =
    token.issue_client_credentials(
      oidc_ctx,
      bot.client.client_id,
      bot.secret.secret,
      None,
      None,
      "Cron/1.0",
    )

  let bot_resp =
    simulate.request(http.Post, "/api/v1/posts")
    |> request.set_header("authorization", "Bearer " <> bot_tok.access_token)
    |> simulate.json_body(json.object([#("body", json.string("Bot alert"))]))
    |> dispatch
  assert bot_resp.status == 201
  let #(bot_post_id, bot_via) = decode_created_post_via(bot_resp)
  assert bot_via == Some(PostVia(kind: ViaBot, label: None))

  let bot_html =
    simulate.read_body(
      dispatch(simulate.request(http.Get, "/posts/" <> bot_post_id)),
    )
  assert string.contains(bot_html, ">bot<")
  assert !string.contains(bot_html, "SecretInternalCronBot")

  // 3. Private OAuth App via `/api/v1/posts` & `/mcp` -> `[app]` / `[mcp]` only, private name hidden
  let priv_cb = "http://127.0.0.1:51201/cb"
  let assert Ok(#(priv_app, _)) =
    client.create_app(
      tx,
      alice.id,
      "MyPrivateScriptApp",
      False,
      client.Private,
      client.Native,
      [priv_cb],
      rw_scopes,
    )
  let priv_api_tok =
    mint_token_for_app(oidc_ctx, alice.id, priv_app, priv_cb, rw_scopes, None)
  let priv_mcp_tok =
    mint_token_for_app(
      oidc_ctx,
      alice.id,
      priv_app,
      priv_cb,
      rw_scopes,
      Some("https://lote.example/mcp"),
    )

  let priv_api_resp =
    simulate.request(http.Post, "/api/v1/posts")
    |> request.set_header("authorization", "Bearer " <> priv_api_tok)
    |> simulate.json_body(
      json.object([#("body", json.string("From private app API"))]),
    )
    |> dispatch
  assert priv_api_resp.status == 201
  let #(priv_api_id, priv_api_via) = decode_created_post_via(priv_api_resp)
  assert priv_api_via == Some(PostVia(kind: ViaApp, label: None))
  let priv_api_html =
    simulate.read_body(
      dispatch(simulate.request(http.Get, "/posts/" <> priv_api_id)),
    )
  assert string.contains(priv_api_html, ">app<")
  assert !string.contains(priv_api_html, "MyPrivateScriptApp")

  let priv_mcp_resp =
    call_mcp_create_post(dispatch, priv_mcp_tok, "From private MCP")
  assert priv_mcp_resp.status == 200
  let #(priv_mcp_id, priv_mcp_via) = decode_mcp_created_post_via(priv_mcp_resp)
  assert priv_mcp_via == Some(PostVia(kind: ViaMcp, label: None))
  let priv_mcp_html =
    simulate.read_body(
      dispatch(simulate.request(http.Get, "/posts/" <> priv_mcp_id)),
    )
  assert string.contains(priv_mcp_html, ">mcp<")
  assert !string.contains(priv_mcp_html, "MyPrivateScriptApp")

  // 4. Public OAuth App via `/api/v1/posts` -> `[app]` + `<bdi>Official Reader</bdi>`
  let pub_cb = "https://reader.example/callback"
  let assert Ok(#(pub_app, _)) =
    client.create_app(
      tx,
      alice.id,
      "Official Reader",
      False,
      client.Public,
      client.Web,
      [pub_cb],
      rw_scopes,
    )
  let pub_tok =
    mint_token_for_app(oidc_ctx, alice.id, pub_app, pub_cb, rw_scopes, None)
  let pub_resp =
    simulate.request(http.Post, "/api/v1/posts")
    |> request.set_header("authorization", "Bearer " <> pub_tok)
    |> simulate.json_body(
      json.object([#("body", json.string("Hello from Official Reader"))]),
    )
    |> dispatch
  assert pub_resp.status == 201
  let #(pub_post_id, pub_via) = decode_created_post_via(pub_resp)
  assert pub_via == Some(PostVia(kind: ViaApp, label: Some("Official Reader")))
  let pub_html =
    simulate.read_body(
      dispatch(simulate.request(http.Get, "/posts/" <> pub_post_id)),
    )
  assert string.contains(pub_html, ">app<")
  assert string.contains(pub_html, "<bdi>Official Reader</bdi>")

  // 5. CIMD Client via `/mcp` -> uses verified domain `agent.example` (not self-asserted `"Web"`!)
  // and retains attribution even after CIMD client row is garbage-collected!
  let assert Ok(Ok(cimd_app)) =
    cimd.resolve_client(tx, fetcher, cimd_cid, fn() { Ok(Nil) })
  let assert Ok(#(cimd_consent_id, _)) =
    grant.ensure_consent_row(tx, alice.id, cimd_app.id)
  let challenge = token.compute_pkce_s256_challenge(valid_verifier)
  let mcp_res = "https://lote.example/mcp"
  let assert Ok(#(cimd_code, cimd_grant_pub_id)) =
    token.issue_authorization_code(
      tx,
      cimd_consent_id,
      rw_scopes,
      mcp_res,
      cimd_cb,
      challenge,
      None,
      "Agent/1.0",
    )
  let assert Ok(cimd_issued) =
    token.exchange_authorization_code(
      oidc_ctx,
      cimd_app,
      cimd_code,
      cimd_cb,
      valid_verifier,
      Some(mcp_res),
    )

  let cimd_mcp_resp =
    call_mcp_create_post(dispatch, cimd_issued.access_token, "Posted by agent")
  assert cimd_mcp_resp.status == 200
  let #(cimd_post_id, cimd_via) = decode_mcp_created_post_via(cimd_mcp_resp)
  assert cimd_via == Some(PostVia(kind: ViaMcp, label: Some("agent.example")))

  // Expire grant + consent grace window + CIMD cache, run GC so CIMD row is deleted
  let assert Ok(_) =
    pog.query(
      "UPDATE oidc_grants SET expires_at = NOW() - INTERVAL '1 minute' WHERE public_id = $1::uuid",
    )
    |> pog.parameter(pog.text(cimd_grant_pub_id))
    |> pog.execute(tx)
  let assert Ok(_) =
    pog.query(
      "UPDATE oidc_consents SET updated_at = NOW() - INTERVAL '10 minutes' WHERE id = $1",
    )
    |> pog.parameter(pog.int(cimd_consent_id))
    |> pog.execute(tx)
  let assert Ok(_) =
    pog.query(
      "UPDATE oidc_clients SET cimd_expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1",
    )
    |> pog.parameter(pog.int(cimd_app.id))
    |> pog.execute(tx)

  let assert Ok(_) = cleanup.run_once(tx, None, 50)
  assert client.find_by_client_id(tx, cimd_cid) == Ok(None)

  // Attribution snapshot survives CIMD GC on Post page, Timeline component, REST API, and MCP!
  let cimd_html =
    simulate.read_body(
      dispatch(simulate.request(http.Get, "/posts/" <> cimd_post_id)),
    )
  assert string.contains(cimd_html, ">mcp<")
  assert string.contains(cimd_html, "<bdi>agent.example</bdi>")

  let #(tl_model, _tl_eff) =
    timeline.init(timeline.Flags(
      db: tx,
      pubsub: post_pubsub,
      rate_limiter: limiter,
      user: None,
      csrf_token: "csrf",
    ))
  let tl_html = element.to_string(timeline.view(tl_model))
  assert string.contains(tl_html, ">bot<")
  assert string.contains(tl_html, ">app<")
  assert string.contains(tl_html, ">mcp<")
  assert string.contains(tl_html, "<bdi>Official Reader</bdi>")
  assert string.contains(tl_html, "<bdi>agent.example</bdi>")
  assert !string.contains(tl_html, "SecretInternalCronBot")
  assert !string.contains(tl_html, "MyPrivateScriptApp")

  let api_get_cimd =
    simulate.request(http.Get, "/api/v1/posts/" <> cimd_post_id)
    |> request.set_header("authorization", "Bearer " <> pub_tok)
    |> dispatch
  assert api_get_cimd.status == 200
  let #(_, fetched_via) = decode_created_post_via(api_get_cimd)
  assert fetched_via
    == Some(PostVia(kind: ViaMcp, label: Some("agent.example")))

  // Also check `GET /api/v1/posts/:id` for Web post returns `"via": null`
  let api_get_web =
    simulate.request(http.Get, "/api/v1/posts/" <> web_post.id)
    |> request.set_header("authorization", "Bearer " <> pub_tok)
    |> dispatch
  assert api_get_web.status == 200
  let #(_, fetched_web_via) = decode_created_post_via(api_get_web)
  assert fetched_web_via == None
}

fn mint_token_for_app(
  oidc_ctx: Oidc,
  user_id: Int,
  app: client.Client,
  redirect_uri: String,
  scopes: set.Set(scope.Scope),
  resource: Option(String),
) -> String {
  let target_audience = option.unwrap(resource, oidc_ctx.issuer)
  let assert Ok(#(consent_id, _)) = case resource {
    None -> {
      let assert Ok(#(id, pub_id, _)) =
        grant.upsert_consent(oidc_ctx.db, user_id, app.id, scopes)
      Ok(#(id, pub_id))
    }
    Some(_) -> grant.ensure_consent_row(oidc_ctx.db, user_id, app.id)
  }
  let challenge = token.compute_pkce_s256_challenge(valid_verifier)
  let assert Ok(#(code, _)) =
    token.issue_authorization_code(
      oidc_ctx.db,
      consent_id,
      scopes,
      target_audience,
      redirect_uri,
      challenge,
      None,
      "TestClient/1.0",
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
  issued.access_token
}

fn call_mcp_create_post(
  dispatch: fn(wisp.Request) -> wisp.Response,
  access_token: String,
  body: String,
) -> wisp.Response {
  let rpc_body =
    json.object([
      #("jsonrpc", json.string("2.0")),
      #("id", json.int(1)),
      #("method", json.string("tools/call")),
      #(
        "params",
        json.object([
          #("name", json.string("create_post")),
          #("arguments", json.object([#("body", json.string(body))])),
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
                  #("name", json.string("attr-test-client")),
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
  |> simulate.string_body(rpc_body)
  |> request.set_header("content-type", "application/json")
  |> request.set_header("accept", "application/json, text/event-stream")
  |> request.set_header("authorization", "Bearer " <> access_token)
  |> request.set_header("mcp-protocol-version", "2026-07-28")
  |> request.set_header("mcp-method", "tools/call")
  |> request.set_header("mcp-name", "create_post")
  |> dispatch
}

fn via_json_decoder() -> decode.Decoder(Option(post_repo.PostVia)) {
  decode.optional({
    use raw_kind <- decode.field("kind", decode.string)
    use label <- decode.field("label", decode.optional(decode.string))
    case post_repo.via_kind_from_string(raw_kind) {
      Some(kind) -> decode.success(PostVia(kind:, label:))
      None -> decode.failure(PostVia(kind: ViaApp, label: None), "ViaKind")
    }
  })
}

fn decode_created_post_via(
  resp: wisp.Response,
) -> #(String, Option(post_repo.PostVia)) {
  let decoder =
    decode.at(["post"], {
      use id <- decode.field("id", decode.string)
      use via <- decode.field("via", via_json_decoder())
      decode.success(#(id, via))
    })
  let assert Ok(pair) = json.parse(simulate.read_body(resp), decoder)
  pair
}

fn decode_mcp_created_post_via(
  resp: wisp.Response,
) -> #(String, Option(post_repo.PostVia)) {
  let decoder =
    decode.at(["result", "structuredContent", "post"], {
      use id <- decode.field("id", decode.string)
      use via <- decode.field("via", via_json_decoder())
      decode.success(#(id, via))
    })
  let assert Ok(pair) = json.parse(simulate.read_body(resp), decoder)
  pair
}
