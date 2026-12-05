import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/set
import gleam/string
import lote/auth/user.{type AuthUser}
import lote/oidc/client.{type Client, type SecretInfo}
import lote/oidc/scope
import lote/web/time as web_time
import lote/web/ui
import lustre/attribute
import lustre/element
import lustre/element/html
import wisp

pub type RevealedSecret {
  RevealedSecret(
    heading: String,
    client_name: Option(String),
    client_id: String,
    secret_label: String,
    raw_secret: String,
  )
}

pub fn index_page(
  current_user: AuthUser,
  clients: List(#(Client, List(SecretInfo))),
  revealed: Option(RevealedSecret),
  error: Option(String),
  csrf_token: String,
  status: Int,
) -> wisp.Response {
  let count_label = case list.length(clients) {
    1 -> "1 registered client"
    n -> int.to_string(n) <> " registered clients"
  }

  let error_el = case error {
    Some(msg) -> ui.alert(ui.Danger, msg)
    None -> element.none()
  }

  let revealed_el = case revealed {
    Some(rev) -> revealed_secret_banner(rev)
    None -> element.none()
  }

  let clients_list = case clients {
    [] -> ui.empty_state("No clients registered yet.")
    _ ->
      html.ul(
        [attribute.class("flex flex-col gap-3")],
        list.map(clients, fn(pair) { client_row(pair.0, pair.1, csrf_token) }),
      )
  }

  let doc =
    ui.app_page(
      title: "Clients - lote",
      user_name: current_user.name,
      csrf_token:,
      active: ui.NavClients,
      head_extra: [
        html.script(
          [attribute.type_("module"), attribute.src("/static/lote-time.js")],
          "",
        ),
      ],
      content: [
        ui.page_heading(
          "Subordinate Bots & Apps",
          Some("Bots and OAuth apps that can act on your account."),
          Some(count_label),
        ),
        error_el,
        revealed_el,
        html.section([attribute.class("mb-10")], [clients_list]),
        html.section([], [
          ui.section_heading("Add a client", None),
          html.div([attribute.class("flex flex-col gap-3")], [
            create_bot_section(csrf_token),
            create_app_section(csrf_token),
          ]),
        ]),
      ],
    )

  wisp.html_response(doc, status)
}

fn revealed_secret_banner(rev: RevealedSecret) -> element.Element(Nil) {
  let name_line = case rev.client_name {
    Some(name) -> secret_field("Client Name", html.span([], [html.text(name)]))
    None -> element.none()
  }

  let label_suffix = case rev.secret_label {
    "" -> ""
    l -> " (" <> l <> ")"
  }

  html.section(
    [
      attribute.role("region"),
      attribute.attribute("aria-label", "One-time client secret"),
      attribute.class(
        "mb-8 border border-warn-line bg-warn-soft p-5 text-warn-ink",
      ),
    ],
    [
      html.p([attribute.class("font-semibold")], [html.text(rev.heading)]),
      html.p([attribute.class("mt-1")], [
        html.text(
          "Copy and store this client secret now. It is displayed only once and cannot be viewed again.",
        ),
      ]),
      html.div([attribute.class("mt-4 flex flex-col gap-3")], [
        name_line,
        secret_field(
          "Client ID",
          html.code(
            [
              attribute.attribute("data-client-id", rev.client_id),
              attribute.class(
                "block break-all border border-line-strong bg-surface px-3 py-2 font-mono text-xs text-ink",
              ),
            ],
            [html.text(rev.client_id)],
          ),
        ),
        secret_field(
          "Client Secret" <> label_suffix,
          html.code(
            [
              attribute.attribute("data-client-secret", rev.raw_secret),
              attribute.class(
                "block break-all border-2 border-warn-line bg-surface px-3 py-2 font-mono text-xs font-medium text-ink",
              ),
            ],
            [html.text(rev.raw_secret)],
          ),
        ),
      ]),
    ],
  )
}

fn secret_field(
  label: String,
  value: element.Element(Nil),
) -> element.Element(Nil) {
  html.div([attribute.class("flex flex-col gap-1")], [
    html.span([attribute.class("text-xs font-medium")], [html.text(label)]),
    value,
  ])
}

fn create_bot_section(csrf_token: String) -> element.Element(Nil) {
  let scope_options =
    list.map(scope.bot_assignable(), fn(sc) {
      #(scope.to_string(sc), sc == scope.PostsRead)
    })

  ui.disclosure(
    "Create subordinate bot",
    Some(
      "Subordinate bots authenticate via OAuth 2.0 client_credentials and act on your personal account within the selected scopes.",
    ),
    False,
    [
      html.form(
        [
          attribute.method("post"),
          attribute.action("/settings/clients/bots"),
          attribute.class("flex flex-col gap-5"),
        ],
        [
          ui.csrf_input(csrf_token),
          html.div([attribute.class("grid grid-cols-1 gap-4 sm:grid-cols-2")], [
            ui.field(
              "Bot name",
              "bot_name",
              html.input([
                attribute.id("bot_name"),
                attribute.type_("text"),
                attribute.name("name"),
                attribute.required(True),
                attribute.maxlength(100),
                attribute.placeholder("Release notifier"),
                attribute.class(ui.input_class),
              ]),
            ),
            ui.field(
              "Secret label (optional)",
              "bot_secret_label",
              html.input([
                attribute.id("bot_secret_label"),
                attribute.type_("text"),
                attribute.name("secret_label"),
                attribute.maxlength(100),
                attribute.placeholder("default"),
                attribute.class(ui.input_class),
              ]),
            ),
          ]),
          ui.checkbox_group("Scopes", "scopes", scope_options),
          html.div([], [
            ui.button_primary(
              [attribute.type_("submit")],
              "Create subordinate bot",
            ),
          ]),
        ],
      ),
    ],
  )
}

fn create_app_section(csrf_token: String) -> element.Element(Nil) {
  let scope_options =
    list.map(scope.all(), fn(sc) {
      #(scope.to_string(sc), sc == scope.OpenId || sc == scope.PostsRead)
    })

  ui.disclosure(
    "Register OAuth App",
    Some(
      "Register an OAuth 2.1 / OIDC application using Authorization Code with PKCE.",
    ),
    False,
    [
      html.form(
        [
          attribute.method("post"),
          attribute.action("/settings/clients/apps"),
          attribute.class("flex flex-col gap-5"),
        ],
        [
          ui.csrf_input(csrf_token),
          html.div([attribute.class("grid grid-cols-1 gap-4 sm:grid-cols-2")], [
            ui.field(
              "App name",
              "app_name",
              html.input([
                attribute.id("app_name"),
                attribute.type_("text"),
                attribute.name("name"),
                attribute.required(True),
                attribute.maxlength(100),
                attribute.placeholder("My OAuth App"),
                attribute.class(ui.input_class),
              ]),
            ),
            ui.field(
              "Client type",
              "app_client_type",
              html.select(
                [
                  attribute.id("app_client_type"),
                  attribute.name("client_type"),
                  attribute.class(ui.input_class),
                ],
                [
                  html.option(
                    [attribute.value("confidential"), attribute.selected(True)],
                    "Confidential (secret + PKCE)",
                  ),
                  html.option([attribute.value("public")], "Public (PKCE only)"),
                ],
              ),
            ),
            ui.field(
              "Application type",
              "app_application_type",
              html.select(
                [
                  attribute.id("app_application_type"),
                  attribute.name("application_type"),
                  attribute.class(ui.input_class),
                ],
                [
                  html.option(
                    [attribute.value("web"), attribute.selected(True)],
                    "Web",
                  ),
                  html.option([attribute.value("native")], "Native"),
                ],
              ),
            ),
            ui.field(
              "Visibility",
              "app_visibility",
              html.select(
                [
                  attribute.id("app_visibility"),
                  attribute.name("visibility"),
                  attribute.class(ui.input_class),
                ],
                [
                  html.option(
                    [attribute.value("private"), attribute.selected(True)],
                    "Private (owner only)",
                  ),
                  html.option([attribute.value("public")], "Public (any user)"),
                ],
              ),
            ),
          ]),
          ui.field(
            "Redirect URIs (one per line)",
            "app_redirect_uris",
            html.textarea(
              [
                attribute.id("app_redirect_uris"),
                attribute.name("redirect_uris"),
                attribute.rows(3),
                attribute.required(True),
                attribute.placeholder(
                  "https://app.example.com/callback\nhttp://127.0.0.1:3000/callback",
                ),
                attribute.class(ui.textarea_mono_class),
              ],
              "",
            ),
          ),
          ui.checkbox_group("Allowed scopes", "scopes", scope_options),
          html.div([], [
            ui.button_primary([attribute.type_("submit")], "Register OAuth App"),
          ]),
        ],
      ),
    ],
  )
}

fn client_row(
  c: Client,
  secrets: List(SecretInfo),
  csrf_token: String,
) -> element.Element(Nil) {
  let badges = case c.kind {
    client.SubordinateBot -> [ui.badge(kind_label(c.kind), ui.Accent)]
    client.ConfidentialApp | client.PublicApp | client.Cimd -> [
      ui.badge(kind_label(c.kind), ui.Accent),
      ui.badge(visibility_label(c.visibility), ui.Neutral),
      ui.badge(application_type_label(c.application_type), ui.Neutral),
    ]
  }

  let scope_badges =
    scope.all()
    |> list.filter(fn(sc) { set.contains(c.allowed_scopes, sc) })
    |> list.map(fn(sc) { ui.code_badge(scope.to_string(sc), ui.Accent) })

  let redirect_uris_el = case c.kind, c.redirect_uris {
    client.SubordinateBot, _ | _, [] -> element.none()
    _, uris ->
      detail_row(
        "Redirect URIs",
        html.ul(
          [attribute.class("flex flex-col gap-0.5 font-mono text-xs text-ink")],
          list.map(uris, fn(u) {
            html.li([attribute.class("break-all")], [html.text(u)])
          }),
        ),
      )
  }

  let secrets_section = case c.kind {
    client.SubordinateBot | client.ConfidentialApp ->
      html.div([attribute.class("mt-4 border-t border-line pt-4")], [
        html.div(
          [attribute.class("flex flex-wrap items-center justify-between gap-2")],
          [
            html.span([attribute.class("font-medium text-ink")], [
              html.text("Client secrets"),
            ]),
            add_secret_form(c.client_id, csrf_token),
          ],
        ),
        case secrets {
          [] ->
            html.p([attribute.class("mt-2 text-sm text-ink-subtle")], [
              html.text("No active secrets."),
            ])
          _ ->
            html.ul(
              [attribute.class("mt-2 divide-y divide-line")],
              list.map(secrets, fn(s) { secret_row(c.client_id, s, csrf_token) }),
            )
        },
      ])

    client.PublicApp ->
      html.p(
        [
          attribute.class(
            "mt-4 border-t border-line pt-4 text-sm text-ink-subtle",
          ),
        ],
        [html.text("Public client (PKCE only — no client secret)")],
      )

    client.Cimd -> element.none()
  }

  html.li([], [
    ui.card([], [
      html.div([attribute.class("flex items-start justify-between gap-3")], [
        html.div(
          [attribute.class("flex min-w-0 flex-wrap items-center gap-2")],
          [
            html.h3(
              [attribute.class("truncate text-base font-semibold text-ink")],
              [
                html.text(c.name),
              ],
            ),
            ..badges
          ],
        ),
        html.form(
          [
            attribute.method("post"),
            attribute.action("/settings/clients/" <> c.client_id <> "/delete"),
          ],
          [
            ui.csrf_input(csrf_token),
            ui.button_danger_quiet([attribute.type_("submit")], "Delete"),
          ],
        ),
      ]),
      html.dl([attribute.class("mt-4 flex flex-col gap-3")], [
        detail_row(
          "Client ID",
          html.code([attribute.class("font-mono text-xs break-all text-ink")], [
            html.text(c.client_id),
          ]),
        ),
        detail_row(
          "Scopes",
          html.div([attribute.class("flex flex-wrap gap-1.5")], scope_badges),
        ),
        redirect_uris_el,
        detail_row(
          "Created",
          html.span([attribute.class("text-ink-muted tabular-nums")], [
            web_time.lote_time(c.created_at, ""),
          ]),
        ),
      ]),
      secrets_section,
    ]),
  ])
}

/// One label/value pair of a client card.
fn detail_row(
  label: String,
  value: element.Element(Nil),
) -> element.Element(Nil) {
  html.div([attribute.class("grid grid-cols-1 gap-1 sm:grid-cols-[8rem_1fr]")], [
    html.dt([attribute.class("text-ink-subtle")], [html.text(label)]),
    html.dd([attribute.class("min-w-0")], [value]),
  ])
}

fn secret_row(
  client_id: String,
  s: SecretInfo,
  csrf_token: String,
) -> element.Element(Nil) {
  let label_el = case s.label {
    "" -> element.none()
    lbl -> html.span([attribute.class("text-ink")], [html.text(lbl)])
  }

  let used_el = case s.last_used_at {
    Some(ts) ->
      html.span([], [
        html.text("Last used "),
        web_time.lote_time(ts, ""),
      ])
    None -> html.span([], [html.text("Never used")])
  }

  let expires_el = case s.expires_at {
    Some(ts) ->
      html.span([], [
        html.text("Expires "),
        web_time.lote_time(ts, ""),
      ])
    None -> element.none()
  }

  html.li(
    [
      attribute.class(
        "flex flex-wrap items-center justify-between gap-2 py-2 text-xs text-ink-subtle tabular-nums",
      ),
    ],
    [
      html.div([attribute.class("flex flex-wrap items-baseline gap-x-3")], [
        html.code([attribute.class("font-mono text-ink")], [
          html.text(s.secret_prefix <> "…"),
        ]),
        label_el,
        html.span([attribute.class("font-mono"), attribute.title(s.public_id)], [
          html.text("#" <> short_id(s.public_id)),
        ]),
        html.span([], [
          html.text("Created "),
          web_time.lote_time(s.created_at, ""),
        ]),
        used_el,
        expires_el,
      ]),
      html.form(
        [
          attribute.method("post"),
          attribute.action(
            "/settings/clients/"
            <> client_id
            <> "/secrets/"
            <> s.public_id
            <> "/revoke",
          ),
        ],
        [
          ui.csrf_input(csrf_token),
          ui.button_danger_quiet([attribute.type_("submit")], "Revoke"),
        ],
      ),
    ],
  )
}

fn add_secret_form(
  client_id: String,
  csrf_token: String,
) -> element.Element(Nil) {
  html.form(
    [
      attribute.method("post"),
      attribute.action("/settings/clients/" <> client_id <> "/secrets"),
      attribute.class("flex items-center gap-2"),
    ],
    [
      ui.csrf_input(csrf_token),
      html.input([
        attribute.type_("text"),
        attribute.name("label"),
        attribute.maxlength(100),
        attribute.placeholder("Secret label"),
        attribute.attribute("aria-label", "Secret label"),
        attribute.class(
          "w-36 border border-line-strong bg-surface px-2.5 py-1.5 text-sm text-ink placeholder:text-ink-subtle focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20",
        ),
      ]),
      ui.button_secondary([attribute.type_("submit")], "Add secret"),
    ],
  )
}

fn kind_label(kind: client.Kind) -> String {
  case kind {
    client.SubordinateBot -> "Subordinate Bot"
    client.ConfidentialApp -> "Confidential App"
    client.PublicApp -> "Public App"
    client.Cimd -> "CIMD"
  }
}

fn visibility_label(visibility: client.Visibility) -> String {
  case visibility {
    client.Private -> "Private"
    client.Public -> "Public"
  }
}

fn application_type_label(application_type: client.ApplicationType) -> String {
  case application_type {
    client.Web -> "Web"
    client.Native -> "Native"
  }
}

fn short_id(id: String) -> String {
  case string.length(id) >= 8 {
    True -> string.slice(id, at_index: string.length(id) - 8, length: 8)
    False -> id
  }
}
