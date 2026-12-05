import gleam/http
import gleam/http/response
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import gleam/uri
import lote/auth.{Auth, Password}
import lote/auth/password
import lote/auth/user
import lote/rate_limit
import lote/realtime/pubsub
import lote/test_helper
import lote/web/csrf
import lote/web/router
import pog
import wisp
import wisp/simulate

const secret = "login_return_to_secret_key_base_0123456789abcdefghijklmnop"

const login_id = "return_to_user"

const correct_password = "secretpass123"

fn dispatcher(tx: pog.Connection) -> fn(wisp.Request) -> wisp.Response {
  let assert Ok(session_revocations) = pubsub.start()
  let assert Ok(post_pubsub) = pubsub.start()
  let auth_ctx =
    Auth(
      db: tx,
      secret_key_base: secret,
      methods: [Password],
      session_revocations:,
      rate_limiter: rate_limit.disabled(),
    )
  fn(req) { router.handle_request(req, auth_ctx, post_pubsub) }
}

/// The value of the `name` input on a rendered page, if the page has one.
fn input_value(page: wisp.Response, name: String) -> Option(String) {
  let body = simulate.read_body(page)
  case string.split_once(body, "name=\"" <> name <> "\"") {
    Error(_) -> None
    Ok(#(before, after)) -> {
      let assert Ok(tag_start) = string.split(before, "<") |> list.last
      let assert Ok(#(tag_end, _)) = string.split_once(after, ">")
      let assert Ok(#(_, value_and_rest)) =
        string.split_once(tag_start <> tag_end, "value=\"")
      let assert Ok(#(value, _)) = string.split_once(value_and_rest, "\"")
      Some(value)
    }
  }
}

/// Opens the login page with `return_to` in its query string, if given.
fn open_login_page(
  dispatch: fn(wisp.Request) -> wisp.Response,
  return_to: Option(String),
) -> #(wisp.Request, wisp.Response) {
  let path = case return_to {
    Some(value) ->
      "/auth/login?" <> uri.query_to_string([#("return_to", value)])
    None -> "/auth/login"
  }
  let req = simulate.browser_request(http.Get, path)
  #(req, dispatch(req))
}

/// Submits the password form from a freshly opened login page, posting
/// `return_to` as the hidden field would.
fn submit_login(
  dispatch: fn(wisp.Request) -> wisp.Response,
  password: String,
  return_to: Option(String),
) -> wisp.Response {
  let #(page_req, page_resp) = open_login_page(dispatch, None)
  let assert Some(token) = input_value(page_resp, csrf.form_field_name)
  let return_to_field = case return_to {
    Some(value) -> [#("return_to", value)]
    None -> []
  }
  simulate.browser_request(http.Post, "/auth/password/login")
  |> simulate.session(page_req, page_resp)
  |> simulate.form_body([
    #(csrf.form_field_name, token),
    #("login_id", login_id),
    #("password", password),
    ..return_to_field
  ])
  |> dispatch
}

pub fn login_page_carries_only_a_safe_return_to_test() {
  use tx <- test_helper.with_db
  let dispatch = dispatcher(tx)
  let hidden_return_to = fn(return_to) {
    let #(_, page) = open_login_page(dispatch, return_to)
    assert page.status == 200
    input_value(page, "return_to")
  }

  assert hidden_return_to(Some("/posts/1?tab=replies"))
    == Some("/posts/1?tab=replies")
  assert hidden_return_to(None) == None
  assert hidden_return_to(Some("https://evil.example/")) == None
  assert hidden_return_to(Some("//evil.example/")) == None
  assert hidden_return_to(Some("/auth/logout")) == None
}

pub fn password_login_returns_only_to_a_safe_return_to_test() {
  use tx <- test_helper.with_db
  let dispatch = dispatcher(tx)
  let assert Ok(created) = user.create(tx, "Return To User")
  let assert Ok(Nil) =
    password.create(tx, created.id, login_id, correct_password)
  let landing = fn(return_to) {
    let resp = submit_login(dispatch, correct_password, return_to)
    assert resp.status == 303
    let assert Ok(location) = response.get_header(resp, "location")
    location
  }
  let form_after_failure = fn(return_to) {
    let resp = submit_login(dispatch, "wrong-password", return_to)
    assert resp.status == 200
    input_value(resp, "return_to")
  }

  // A safe return_to is where the browser lands, and survives a failed
  // attempt so the next one still goes there
  assert landing(Some("/posts/1?tab=replies")) == "/posts/1?tab=replies"
  assert form_after_failure(Some("/posts/1?tab=replies"))
    == Some("/posts/1?tab=replies")

  // Anything else is dropped: the browser lands on the home page
  assert landing(None) == "/"
  assert landing(Some("//evil.example/")) == "/"
  assert landing(Some("/auth/login")) == "/"
  assert form_after_failure(Some("//evil.example/")) == None
}
