import gleam/http
import gleam/http/request
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/set
import gleam/string
import lote/auth.{Auth, Password}
import lote/auth/session
import lote/auth/user
import lote/oidc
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
import lote/web/csrf
import lote/web/router
import pog
import wisp
import wisp/simulate

const test_secret =
  "audience_consent_cleanup_test_secret_key_base_0123456789abcdefgh"

const test_issuer = "https://lote.example"

const valid_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

pub fn non_default_audience_connected_apps_view_displays_grant_scopes_and_revokes_test() {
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
      "198.51.100.88",
    )
  }

  let assert Ok(alice) = user.create(tx, "AliceMcpGrantsView")
  let redirect_uri = "http://127.0.0.1:49000/callback"
  let granted_scopes = set.from_list([scope.PostsRead, scope.PostsWrite])
  let assert Ok(#(app, _)) =
    client.create_app(
      tx,
      alice.id,
      "MCP Desktop App",
      False,
      client.Public,
      client.Native,
      [redirect_uri],
      granted_scopes,
    )

  // Non-default audience (`/mcp`) stores empty scopes `{}` on `oidc_consents`
  // and stores `granted_scopes` on `oidc_grants`
  let mcp_resource = "https://lote.example/mcp"
  let assert Ok(#(consent_id, consent_pub_id, _)) =
    grant.ensure_consent_row(tx, alice.id, app.id)
    |> fn(res) {
      case res {
        Ok(#(id, pub_id)) -> Ok(#(id, pub_id, set.new()))
        Error(e) -> Error(e)
      }
    }

  let challenge = token.compute_pkce_s256_challenge(valid_verifier)
  let assert Ok(#(code, _)) =
    token.issue_authorization_code(
      tx,
      consent_id,
      granted_scopes,
      mcp_resource,
      redirect_uri,
      challenge,
      None,
      "MCPDesktop/1.0",
    )
  let assert Ok(issued) =
    token.exchange_authorization_code(
      oidc_ctx,
      app,
      code,
      redirect_uri,
      valid_verifier,
      Some(mcp_resource),
    )

  let browser_init = simulate.browser_request(http.Get, "/")
  let assert Ok(login_carrier) =
    session.create(
      wisp.response(200),
      browser_init,
      tx,
      test_secret,
      user.AuthUser(id: alice.id, name: alice.name),
    )

  let grants_req =
    simulate.browser_request(http.Get, "/settings/grants")
    |> simulate.session(browser_init, login_carrier)
  let grants_resp = dispatch(grants_req)
  assert grants_resp.status == 200
  let html_body = simulate.read_body(grants_resp)

  // Connected Apps section shows `scopes: posts:read posts:write` (not empty!)
  let assert Ok(#(connected_section, _active_section)) =
    string.split_once(html_body, "Active Grants &amp; Token Sessions")
  assert string.contains(connected_section, "MCP Desktop App")
  assert string.contains(connected_section, "scopes: posts:read posts:write")

  // Revoking the Connected App consent cascades to the `/mcp` grant & token
  let csrf_token = extract_csrf_from_html(html_body)
  let revoke_resp =
    simulate.browser_request(
      http.Post,
      "/settings/grants/consents/" <> consent_pub_id <> "/revoke",
    )
    |> simulate.session(grants_req, grants_resp)
    |> simulate.form_body([#(csrf.form_field_name, csrf_token)])
    |> dispatch
  assert revoke_resp.status == 303

  let mcp_probe =
    simulate.request(http.Post, "/mcp")
    |> simulate.string_body("{}")
    |> request.set_header("content-type", "application/json")
    |> request.set_header("authorization", "Bearer " <> issued.access_token)
    |> dispatch
  assert mcp_probe.status == 401
}

pub fn cleanup_protects_inflight_empty_consent_then_collects_orphaned_consent_and_expired_cimd_test() {
  use tx <- test_helper.with_db
  let assert Ok(alice) = user.create(tx, "AliceOrphanConsent")

  let cid = "https://ephemeral-mcp.example/oauth/client.json"
  let cb = "http://127.0.0.1:50100/cb"
  let doc =
    json.object([
      #("client_id", json.string(cid)),
      #("client_name", json.string("Ephemeral MCP")),
      #("application_type", json.string("native")),
      #("redirect_uris", json.array([cb], json.string)),
      #("token_endpoint_auth_method", json.string("none")),
      #("scope", json.string("posts:read")),
    ])
    |> json.to_string

  let fetcher = fn(_url) {
    Ok(
      cimd.FetchResponse(
        status: 200,
        content_type: "application/json",
        cache_control: Some("max-age=60"),
        body: <<doc:utf8>>,
      ),
    )
  }

  let assert Ok(Ok(cimd_client)) =
    cimd.resolve_client(tx, fetcher, cid, fn() { Ok(Nil) })

  // 1. Freshly created empty consent (simulating in-flight POST /oidc/authorize)
  // is NOT deleted within the 5-minute grace window!
  let assert Ok(#(consent_id, _)) =
    grant.ensure_consent_row(tx, alice.id, cimd_client.id)
  assert cleanup.run_once(tx, None, 50) == Ok(0)
  let assert Ok(Some(_)) = grant.find_consent(tx, alice.id, cimd_client.id)

  // 2. Create a grant for `/mcp`, then expire the grant, age the empty consent
  // past 5 minutes, and expire `cimd_expires_at` -> single `cleanup.run_once`
  // cleans up the expired grant, the orphaned empty consent, AND the CIMD row!
  let assert Ok(#(grant_id, _, _)) =
    grant.create_grant(
      tx,
      consent_id,
      set.from_list([scope.PostsRead]),
      "https://lote.example/mcp",
      "EphemeralMCP/1.0",
      60,
    )

  let assert Ok(_) =
    pog.query(
      "UPDATE oidc_grants SET expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1",
    )
    |> pog.parameter(pog.int(grant_id))
    |> pog.execute(tx)

  let assert Ok(_) =
    pog.query(
      "UPDATE oidc_consents SET updated_at = NOW() - INTERVAL '10 minutes' WHERE id = $1",
    )
    |> pog.parameter(pog.int(consent_id))
    |> pog.execute(tx)

  let assert Ok(_) =
    pog.query(
      "UPDATE oidc_clients SET cimd_expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1",
    )
    |> pog.parameter(pog.int(cimd_client.id))
    |> pog.execute(tx)

  // 1 expired grant + 1 orphaned empty consent + 1 expired unused CIMD client == 3
  assert cleanup.run_once(tx, None, 50) == Ok(3)
  assert grant.find_consent(tx, alice.id, cimd_client.id) == Ok(None)
  assert client.find_by_client_id(tx, cid) == Ok(None)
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
