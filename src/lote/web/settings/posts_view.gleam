import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import gleam/uri
import lote/auth/user.{type AuthUser}
import lote/db/post_repo.{
  type ClientPostSummary, type PostRow, type PostVia, type UserPostFilter,
  AllOwnPosts, ByClientId, PostVia, WebOnlyPosts,
}
import lote/web/time as web_time
import lustre/attribute
import lustre/element
import lustre/element/html
import wisp

pub const posts_path = "/settings/posts"

pub fn client_posts_path(client_id: String) -> String {
  posts_path <> "?client_id=" <> encode_query_value(client_id)
}

pub fn web_posts_path() -> String {
  posts_path <> "?source=web"
}

fn page_path(filter: UserPostFilter, before_id: Option(String)) -> String {
  let base_params = case filter {
    AllOwnPosts -> []
    WebOnlyPosts -> [#("source", "web")]
    ByClientId(client_id) -> [#("client_id", client_id)]
  }
  let params = case before_id {
    None -> base_params
    Some(before) -> list.append(base_params, [#("before", before)])
  }
  case params {
    [] -> posts_path
    _ ->
      posts_path
      <> "?"
      <> {
        list.map(params, fn(kv) { kv.0 <> "=" <> encode_query_value(kv.1) })
        |> string.join("&")
      }
  }
}

fn encode_query_value(value: String) -> String {
  string.replace(uri.percent_encode(value), each: "+", with: "%2B")
}

pub fn index_page(
  current_user: AuthUser,
  filter: UserPostFilter,
  client_summaries: List(ClientPostSummary),
  posts: List(PostRow),
  has_more: Bool,
) -> wisp.Response {
  let selected_summary = case filter {
    ByClientId(target_id) ->
      list.find(client_summaries, fn(s) { s.client_id == target_id })
      |> option.from_result
    _ -> None
  }

  let heading_title = case filter, selected_summary {
    AllOwnPosts, _ -> "My posts"
    WebOnlyPosts, _ -> "My posts · Web"
    ByClientId(cid), Some(summary) ->
      "My posts · " <> summary_display_name(summary, cid)
    ByClientId(cid), None -> "My posts · " <> cid
  }

  let filter_bar = render_filter_bar(filter, client_summaries)

  let client_banner = case filter {
    ByClientId(cid) -> render_client_banner(current_user, cid, selected_summary)
    _ -> element.none()
  }

  let posts_section = case posts {
    [] ->
      html.p(
        [
          attribute.class(
            "border-y border-neutral-200 py-8 text-xs text-neutral-400",
          ),
        ],
        [html.text("No matching posts.")],
      )
    _ ->
      html.ul(
        [
          attribute.class(
            "divide-y divide-neutral-200 border-y border-neutral-200",
          ),
        ],
        list.map(posts, post_row_view),
      )
  }

  let pagination = case has_more, list.last(posts) {
    True, Ok(last_post) ->
      html.div([attribute.class("mt-4 flex justify-center")], [
        html.a(
          [
            attribute.href(page_path(filter, Some(last_post.id))),
            attribute.class(
              "border border-neutral-300 px-3 py-1.5 text-xs font-medium text-neutral-700 hover:border-neutral-950 hover:text-neutral-950",
            ),
          ],
          [html.text("Load older")],
        ),
      ])
    _, _ -> element.none()
  }

  let doc =
    html.html([attribute.lang("ja"), attribute.class("bg-white")], [
      html.head([], [
        html.meta([attribute.charset("utf-8")]),
        html.meta([
          attribute.name("viewport"),
          attribute.content("width=device-width, initial-scale=1"),
        ]),
        html.title([], heading_title <> " - lote"),
        html.link([
          attribute.rel("stylesheet"),
          attribute.href("/static/app.css"),
        ]),
        html.script(
          [attribute.type_("module"), attribute.src("/static/lote-time.js")],
          "",
        ),
      ]),
      html.body([attribute.class("min-h-screen bg-white text-neutral-950")], [
        html.div(
          [
            attribute.class(
              "mx-auto min-h-screen max-w-2xl border-x border-neutral-200",
            ),
          ],
          [
            html.header(
              [
                attribute.class(
                  "flex h-11 items-center justify-between border-b border-neutral-200 px-4",
                ),
              ],
              [
                html.a(
                  [
                    attribute.href("/"),
                    attribute.class(
                      "font-mono text-sm font-bold tracking-tight text-neutral-950",
                    ),
                  ],
                  [html.text("lote")],
                ),
                html.div([attribute.class("flex items-center gap-3 text-xs")], [
                  html.span([attribute.class("font-medium text-neutral-900")], [
                    html.bdi([], [html.text(current_user.name)]),
                  ]),
                  nav_link("/", "Timeline"),
                  nav_link("/settings/clients", "Clients"),
                  nav_link("/settings/grants", "Grants"),
                  nav_link("/sessions", "Sessions"),
                ]),
              ],
            ),
            html.main([attribute.class("px-4 py-6")], [
              html.div([attribute.class("mb-4")], [
                html.h1(
                  [attribute.class("text-sm font-semibold text-neutral-950")],
                  [html.text("My posts")],
                ),
                html.p([attribute.class("mt-1 text-xs text-neutral-500")], [
                  html.text(
                    "Only visible to you. Filter your posts by browser or client.",
                  ),
                ]),
              ]),
              filter_bar,
              client_banner,
              posts_section,
              pagination,
            ]),
          ],
        ),
      ]),
    ])
    |> element.to_document_string

  wisp.html_response(doc, 200)
}

fn nav_link(href: String, label: String) -> element.Element(Nil) {
  html.a(
    [
      attribute.href(href),
      attribute.class(
        "text-neutral-500 underline-offset-2 hover:text-neutral-950 hover:underline",
      ),
    ],
    [html.text(label)],
  )
}

fn render_filter_bar(
  active_filter: UserPostFilter,
  summaries: List(ClientPostSummary),
) -> element.Element(Nil) {
  let all_chip =
    filter_chip(posts_path, "All", None, active_filter == AllOwnPosts)
  let web_chip =
    filter_chip(web_posts_path(), "Web", None, active_filter == WebOnlyPosts)
  let client_chips =
    list.map(summaries, fn(s) {
      let is_active = active_filter == ByClientId(s.client_id)
      let label = summary_display_name(s, s.client_id)
      filter_chip(
        client_posts_path(s.client_id),
        label,
        Some(s.post_count),
        is_active,
      )
    })

  html.nav(
    [
      attribute.attribute("aria-label", "Filter your posts by source"),
      attribute.class("mb-4 flex flex-wrap items-center gap-1.5"),
    ],
    [all_chip, web_chip, ..client_chips],
  )
}

fn filter_chip(
  href: String,
  label: String,
  count: Option(Int),
  is_active: Bool,
) -> element.Element(Nil) {
  let classes = case is_active {
    True ->
      "inline-flex items-center gap-1 border border-neutral-950 bg-neutral-950 px-2 py-1 text-xs font-medium text-white"
    False ->
      "inline-flex items-center gap-1 border border-neutral-300 bg-white px-2 py-1 text-xs text-neutral-700 hover:border-neutral-950 hover:text-neutral-950"
  }
  let count_el = case count {
    None -> element.none()
    Some(n) ->
      html.span(
        [
          attribute.class(case is_active {
            True -> "font-mono text-[10px] text-neutral-300 tabular-nums"
            False -> "font-mono text-[10px] text-neutral-400 tabular-nums"
          }),
        ],
        [html.text(int.to_string(n))],
      )
  }
  html.a(
    [
      attribute.href(href),
      attribute.class(classes),
      case is_active {
        True -> attribute.attribute("aria-current", "page")
        False -> attribute.none()
      },
    ],
    [
      html.span([attribute.class("max-w-48 truncate")], [html.text(label)]),
      count_el,
    ],
  )
}

fn render_client_banner(
  current_user: AuthUser,
  client_id: String,
  summary: Option(ClientPostSummary),
) -> element.Element(Nil) {
  let #(title_text, status_label, manage_link) = case summary {
    Some(s) -> {
      let name = summary_display_name(s, client_id)
      let status = case s.client_name {
        Some(_) -> "Active"
        None -> "Removed"
      }
      let link = case s.client_owner_user_id, s.client_name {
        Some(owner_id), Some(_) if owner_id == current_user.id ->
          html.a(
            [
              attribute.href("/settings/clients"),
              attribute.class(
                "shrink-0 border border-neutral-300 px-2 py-1 text-xs text-neutral-700 hover:border-neutral-950 hover:text-neutral-950",
              ),
            ],
            [html.text("Manage in Clients")],
          )
        _, Some(_) ->
          html.a(
            [
              attribute.href("/settings/grants"),
              attribute.class(
                "shrink-0 border border-neutral-300 px-2 py-1 text-xs text-neutral-700 hover:border-neutral-950 hover:text-neutral-950",
              ),
            ],
            [html.text("Manage in Grants")],
          )
        _, None -> element.none()
      }
      #(name, status, link)
    }
    None -> #(client_id, "No posts", element.none())
  }

  html.section(
    [
      attribute.class(
        "mb-4 flex items-start justify-between gap-3 border border-neutral-200 bg-neutral-50 px-3 py-2.5",
      ),
    ],
    [
      html.div([attribute.class("min-w-0")], [
        html.div([attribute.class("flex flex-wrap items-center gap-2")], [
          html.span(
            [attribute.class("truncate text-xs font-semibold text-neutral-950")],
            [html.text(title_text)],
          ),
          html.span(
            [
              attribute.class(
                "border border-neutral-300 bg-white px-1 py-px font-mono text-[10px] text-neutral-600",
              ),
            ],
            [html.text(status_label)],
          ),
        ]),
        html.p(
          [
            attribute.class(
              "mt-1 break-all font-mono text-[11px] text-neutral-500",
            ),
          ],
          [html.text(client_id)],
        ),
      ]),
      manage_link,
    ],
  )
}

fn post_row_view(post: PostRow) -> element.Element(Nil) {
  html.li([attribute.class("py-3.5")], [
    html.div([attribute.class("flex flex-wrap items-baseline gap-2 text-xs")], [
      html.span([attribute.class("font-semibold text-neutral-950")], [
        html.text(post.author_name),
      ]),
      via_badge(post.via, post.via_client_id),
      html.a(
        [
          attribute.href("/posts/" <> post.id),
          attribute.class(
            "ml-auto shrink-0 font-mono text-xs text-neutral-400 tabular-nums hover:text-neutral-950 hover:underline",
          ),
        ],
        [web_time.lote_time(post.created_at, "")],
      ),
    ]),
    html.p(
      [
        attribute.class(
          "mt-1.5 whitespace-pre-wrap break-words text-sm leading-relaxed text-neutral-900",
        ),
      ],
      [html.text(post.body)],
    ),
  ])
}

fn via_badge(
  via: Option(PostVia),
  client_id: Option(String),
) -> element.Element(Nil) {
  case via {
    None -> element.none()
    Some(PostVia(kind:, label:)) -> {
      let kind_el =
        html.span(
          [
            attribute.class(
              "border border-neutral-300 bg-neutral-50 px-1 py-px font-mono text-[10px] font-medium text-neutral-600",
            ),
          ],
          [html.text(post_repo.via_kind_to_string(kind))],
        )
      let inner = case label {
        None -> [kind_el]
        Some(lbl) -> [
          kind_el,
          html.span(
            [
              attribute.title(lbl),
              attribute.class(
                "max-w-40 truncate font-mono text-[11px] text-neutral-500",
              ),
            ],
            [html.text(lbl)],
          ),
        ]
      }
      case client_id {
        Some(cid) ->
          html.a(
            [
              attribute.href(client_posts_path(cid)),
              attribute.title("Filter posts from this client"),
              attribute.class(
                "inline-flex min-w-0 items-baseline gap-1 hover:underline",
              ),
            ],
            inner,
          )
        None ->
          html.span(
            [attribute.class("inline-flex min-w-0 items-baseline gap-1")],
            inner,
          )
      }
    }
  }
}

fn summary_display_name(
  summary: ClientPostSummary,
  fallback_client_id: String,
) -> String {
  case summary.client_name, summary.last_via_label {
    Some(name), _ -> name
    None, Some(label) -> label
    None, None -> fallback_client_id
  }
}
