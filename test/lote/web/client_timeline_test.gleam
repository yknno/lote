import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/option.{None, Some}
import gleam/set
import gleam/string
import lote/auth.{Auth, Password}
import lote/auth/session
import lote/auth/user
import lote/db/post_repo
import lote/oidc
import lote/oidc/client
import lote/oidc/scope
import lote/oidc/token
import lote/rate_limit
import lote/realtime/pubsub
import lote/test_helper
import lote/web/components/timeline
import lote/web/router
import lote/web/settings/posts_view
import lustre/element
import wisp
import wisp/simulate

const secret_key = "client_timeline_test_secret_key_base_0123456789abcdefghijkl"

const test_issuer = "https://lote.example"

fn render_timeline_html(model: timeline.Model) -> String {
  model
  |> timeline.view
  |> element.to_string
}

pub fn private_client_timeline_and_owner_only_links_test() {
  use tx <- test_helper.with_db
  let assert Ok(session_revocations) = pubsub.start()
  let assert Ok(grant_revocations) = pubsub.start()
  let assert Ok(post_pubsub) = pubsub.start()
  let limiter = rate_limit.disabled()

  let auth_ctx =
    Auth(
      db: tx,
      secret_key_base: secret_key,
      methods: [Password],
      session_revocations:,
      rate_limiter: limiter,
    )
  let oidc_ctx = oidc.new(tx, test_issuer, grant_revocations, limiter)

  let dispatch = fn(req: wisp.Request) {
    router.handle_request_with_oidc(
      req,
      auth_ctx,
      oidc_ctx,
      post_pubsub,
      "127.0.0.1",
    )
  }

  let assert Ok(alice) = user.create(tx, "ClientTlAlice")
  let assert Ok(bob) = user.create(tx, "ClientTlBob")

  // Unauthenticated GET /settings/posts -> 303 /auth/login
  let anon_resp =
    dispatch(simulate.browser_request(http.Get, "/settings/posts"))
  assert anon_resp.status == 303
  assert response.get_header(anon_resp, "location") == Ok("/auth/login")

  // Alice creates a private SubordinateBot and posts via API + Web
  let assert Ok(alice_bot) =
    client.create_subordinate_bot(
      tx,
      alice.id,
      "Alice Secret Bot",
      set.from_list([scope.PostsRead, scope.PostsWrite]),
      "v1",
      None,
    )
  let assert Ok(bot_tok) =
    token.issue_client_credentials(
      oidc_ctx,
      alice_bot.client.client_id,
      alice_bot.secret.secret,
      None,
      None,
      "AliceBot/1.0",
    )

  let api_post_resp =
    simulate.request(http.Post, "/api/v1/posts")
    |> request.set_header("authorization", "Bearer " <> bot_tok.access_token)
    |> simulate.string_body("{\"body\":\"from alice bot\"}")
    |> request.set_header("content-type", "application/json")
    |> dispatch
  assert api_post_resp.status == 201
  let assert Ok(loc) = response.get_header(api_post_resp, "location")
  let bot_post_id = string.drop_start(loc, 7)

  // Public API must never leak via_client_id
  let api_list_resp =
    simulate.request(http.Get, "/api/v1/posts")
    |> request.set_header("authorization", "Bearer " <> bot_tok.access_token)
    |> dispatch
  assert api_list_resp.status == 200
  assert !string.contains(
    simulate.read_body(api_list_resp),
    alice_bot.client.client_id,
  )

  let assert Ok(_web_post) = post_repo.create(tx, alice.id, "from alice web")
  let assert Ok(_bob_post) = post_repo.create(tx, bob.id, "from bob web")

  // Create sessions for Alice and Bob
  let login_req = simulate.browser_request(http.Post, "/auth/password/login")
  let assert Ok(alice_login) =
    session.create(wisp.ok(), login_req, tx, secret_key, alice)
  let assert Ok(bob_login) =
    session.create(wisp.ok(), login_req, tx, secret_key, bob)

  let alice_get = fn(path: String) {
    simulate.browser_request(http.Get, path)
    |> simulate.session(login_req, alice_login)
    |> dispatch
  }
  let bob_get = fn(path: String) {
    simulate.browser_request(http.Get, path)
    |> simulate.session(login_req, bob_login)
    |> dispatch
  }

  let expected_client_href =
    posts_view.client_posts_path(alice_bot.client.client_id)

  // 1. Post detail page: owner sees clickable via_badge link, Bob and anon do NOT see client_id
  let owner_detail = alice_get("/posts/" <> bot_post_id)
  assert owner_detail.status == 200
  assert string.contains(simulate.read_body(owner_detail), expected_client_href)

  let bob_detail = bob_get("/posts/" <> bot_post_id)
  assert bob_detail.status == 200
  assert !string.contains(
    simulate.read_body(bob_detail),
    alice_bot.client.client_id,
  )
  assert !string.contains(simulate.read_body(bob_detail), "/settings/posts")

  let anon_detail =
    dispatch(simulate.browser_request(http.Get, "/posts/" <> bot_post_id))
  assert anon_detail.status == 200
  assert !string.contains(
    simulate.read_body(anon_detail),
    alice_bot.client.client_id,
  )

  // 2. Timeline Server Component: owner sees clickable link, Bob and anon do NOT
  let #(alice_model, _) =
    timeline.init(timeline.Flags(
      db: tx,
      pubsub: post_pubsub,
      rate_limiter: limiter,
      user: Some(alice),
      csrf_token: "tok",
    ))
  assert string.contains(
    render_timeline_html(alice_model),
    expected_client_href,
  )

  let #(bob_model, _) =
    timeline.init(timeline.Flags(
      db: tx,
      pubsub: post_pubsub,
      rate_limiter: limiter,
      user: Some(bob),
      csrf_token: "tok",
    ))
  let bob_tl_html = render_timeline_html(bob_model)
  assert !string.contains(bob_tl_html, alice_bot.client.client_id)
  assert !string.contains(bob_tl_html, "/settings/posts")

  // 3. GET /settings/posts (All) shows Alice's Web + Bot posts, never Bob's
  let all_resp = alice_get("/settings/posts")
  assert all_resp.status == 200
  assert response.get_header(all_resp, "cache-control") == Ok("no-store")
  let all_body = simulate.read_body(all_resp)
  assert string.contains(all_body, "from alice bot")
  assert string.contains(all_body, "from alice web")
  assert !string.contains(all_body, "from bob web")
  assert string.contains(all_body, "Alice Secret Bot")

  // 4. GET /settings/posts?source=web shows only Alice's Web posts
  let web_resp = alice_get("/settings/posts?source=web")
  assert web_resp.status == 200
  let web_body = simulate.read_body(web_resp)
  assert string.contains(web_body, "from alice web")
  assert !string.contains(web_body, "from alice bot")

  // 5. GET /settings/posts?client_id=<bot> shows only Alice's Bot posts + Manage in Clients
  let client_resp = alice_get(expected_client_href)
  assert client_resp.status == 200
  let client_body = simulate.read_body(client_resp)
  assert string.contains(client_body, "from alice bot")
  assert !string.contains(client_body, "from alice web")
  assert string.contains(client_body, "Alice Secret Bot")
  assert string.contains(client_body, "Active")
  assert string.contains(client_body, "Manage in Clients")

  // 6. Bob probing Alice's private client_id sees no posts and NO leak of Alice's bot name
  let bob_probe = bob_get(expected_client_href)
  assert bob_probe.status == 200
  let bob_probe_body = simulate.read_body(bob_probe)
  assert string.contains(bob_probe_body, "No matching posts.")
  assert !string.contains(bob_probe_body, "from alice bot")
  assert !string.contains(bob_probe_body, "Alice Secret Bot")
  assert !string.contains(bob_probe_body, "Manage in Clients")

  // 7. After Alice deletes the bot, historical posts remain grouped under its client_id as Removed
  let assert Ok(Some(_)) =
    client.delete_for_owner(tx, alice.id, alice_bot.client.client_id)
  let after_delete = alice_get(expected_client_href)
  assert after_delete.status == 200
  let after_delete_body = simulate.read_body(after_delete)
  assert string.contains(after_delete_body, "from alice bot")
  assert string.contains(after_delete_body, "Removed")
  assert !string.contains(after_delete_body, "Manage in Clients")
}
