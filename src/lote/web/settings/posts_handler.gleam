import gleam/http
import gleam/http/response
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import gleam/uri
import lote/auth.{type Auth}
import lote/db/post_repo
import lote/web/guard
import lote/web/settings/posts_view
import wisp

const page_size = 20

pub fn handle_request(
  req: wisp.Request,
  segments: List(String),
  auth_ctx: Auth,
) -> wisp.Response {
  case req.method, segments {
    http.Get, [] -> handle_index(req, auth_ctx)
    http.Head, [] -> handle_index(req, auth_ctx)
    _, [] -> wisp.method_not_allowed([http.Get, http.Head])
    _, _ -> wisp.not_found()
  }
}

fn handle_index(req: wisp.Request, auth_ctx: Auth) -> wisp.Response {
  use active <- guard.require_session_or_redirect(req, auth_ctx)

  let query = case req.query {
    None | Some("") -> []
    Some(raw) ->
      case uri.parse_query(raw) {
        Ok(pairs) -> pairs
        Error(_) -> []
      }
  }

  let filter = case list.key_find(query, "client_id") {
    Ok(raw_cid) ->
      case string.trim(raw_cid) {
        "" -> parse_source_filter(query)
        cid -> post_repo.ByClientId(cid)
      }
    Error(_) -> parse_source_filter(query)
  }

  let before_id = case list.key_find(query, "before") {
    Ok(raw_before) ->
      case string.trim(raw_before) {
        "" -> None
        before -> Some(before)
      }
    Error(_) -> None
  }

  use client_summaries <- guard.ok_or_internal_error(
    post_repo.list_post_clients_for_user(auth_ctx.db, active.user.id),
    "list post clients for user",
  )

  use #(posts, has_more) <- guard.ok_or_internal_error(
    post_repo.list_for_user_page(
      auth_ctx.db,
      active.user.id,
      filter,
      page_size,
      before_id,
    ),
    "list user posts",
  )

  posts_view.index_page(active.user, filter, client_summaries, posts, has_more)
  |> response.set_header("cache-control", "no-store")
}

fn parse_source_filter(
  query: List(#(String, String)),
) -> post_repo.UserPostFilter {
  case list.key_find(query, "source") {
    Ok("web") -> post_repo.WebOnlyPosts
    _ -> post_repo.AllOwnPosts
  }
}
