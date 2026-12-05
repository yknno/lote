//// Shared page shell and UI primitives, so every server-rendered page uses
//// the same layout, header, and component styles.
////
//// Colors come from the semantic tokens in `src/lote.css` (`accent`, `ink`,
//// `line`, ...). Tailwind only picks up class names that appear literally in
//// the source, so every class string here is written out in full: never
//// build one by concatenation.

import gleam/list
import gleam/option.{type Option, None, Some}
import lote/web/csrf
import lustre/attribute.{type Attribute}
import lustre/element.{type Element}
import lustre/element/html

// --- Page shell --------------------------------------------------------------

/// The navigation item of the current page, highlighted in the header.
pub type Nav {
  NavTimeline
  NavClients
  NavGrants
  NavSessions
  NavNone
}

/// A full HTML document: `<head>` with the stylesheet, plus `head_extra`
/// (page scripts and the like), and `body`.
pub fn document(
  title title: String,
  head_extra head_extra: List(Element(msg)),
  body body: List(Element(msg)),
) -> String {
  html.html([attribute.lang("ja"), attribute.class("bg-canvas")], [
    html.head([], [
      html.meta([attribute.charset("utf-8")]),
      html.meta([
        attribute.name("viewport"),
        attribute.content("width=device-width, initial-scale=1"),
      ]),
      html.title([], title),
      html.link([attribute.rel("stylesheet"), attribute.href("/static/app.css")]),
      ..head_extra
    ]),
    html.body(
      [attribute.class("min-h-screen bg-canvas text-sm text-ink antialiased")],
      body,
    ),
  ])
  |> element.to_document_string
}

/// A signed-in page: document, app header, and a centered main column.
pub fn app_page(
  title title: String,
  user_name user_name: String,
  csrf_token csrf_token: String,
  active active: Nav,
  head_extra head_extra: List(Element(msg)),
  content content: List(Element(msg)),
) -> String {
  document(title:, head_extra:, body: [
    app_header(user_name, csrf_token, active),
    html.main([attribute.class("mx-auto max-w-3xl px-4 py-8")], content),
  ])
}

/// The header bar shown on every signed-in page. On narrow screens the
/// navigation drops to a second row so nothing overflows.
pub fn app_header(
  user_name: String,
  csrf_token: String,
  active: Nav,
) -> Element(msg) {
  html.header([attribute.class("border-b border-line bg-surface")], [
    html.div(
      [
        attribute.class(
          "mx-auto flex max-w-3xl flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-2 sm:h-14 sm:flex-nowrap sm:py-0",
        ),
      ],
      [
        brand(),
        html.nav(
          [
            attribute.attribute("aria-label", "Main"),
            attribute.class(
              "order-last -mx-2.5 flex w-full items-center gap-1 overflow-x-auto sm:order-none sm:mx-0 sm:ml-auto sm:w-auto",
            ),
          ],
          [
            nav_link("/", "Timeline", active == NavTimeline),
            nav_link("/settings/clients", "Clients", active == NavClients),
            nav_link("/settings/grants", "Grants", active == NavGrants),
            nav_link("/sessions", "Sessions", active == NavSessions),
          ],
        ),
        html.div([attribute.class("flex min-w-0 items-center gap-1")], [
          html.span(
            [attribute.class("mx-2 hidden h-5 w-px bg-line sm:block")],
            [],
          ),
          html.span([attribute.class("truncate font-medium text-ink")], [
            html.text(user_name),
          ]),
          html.form(
            [attribute.method("post"), attribute.action("/auth/logout")],
            [
              csrf_input(csrf_token),
              html.button(
                [
                  attribute.type_("submit"),
                  attribute.class(
                    "cursor-pointer whitespace-nowrap px-2.5 py-1.5 text-ink-subtle hover:bg-surface-muted hover:text-ink",
                  ),
                ],
                [html.text("Log out")],
              ),
            ],
          ),
        ]),
      ],
    ),
  ])
}

/// The "lote" wordmark linking home.
pub fn brand() -> Element(msg) {
  html.a(
    [
      attribute.href("/"),
      attribute.class(
        "flex shrink-0 items-center gap-2 font-mono text-base font-bold tracking-tight text-ink",
      ),
    ],
    [
      html.span([attribute.class("inline-block size-2.5 bg-accent")], []),
      html.text("lote"),
    ],
  )
}

fn nav_link(href: String, label: String, is_active: Bool) -> Element(msg) {
  case is_active {
    True ->
      html.a(
        [
          attribute.href(href),
          attribute.attribute("aria-current", "page"),
          attribute.class(
            "whitespace-nowrap bg-accent-soft px-2.5 py-1.5 font-medium text-accent-ink",
          ),
        ],
        [html.text(label)],
      )
    False ->
      html.a(
        [
          attribute.href(href),
          attribute.class(
            "whitespace-nowrap px-2.5 py-1.5 text-ink-muted hover:bg-surface-muted hover:text-ink",
          ),
        ],
        [html.text(label)],
      )
  }
}

// --- Headings and containers ------------------------------------------------

/// The title block at the top of a page.
pub fn page_heading(
  title: String,
  description: Option(String),
  meta: Option(String),
) -> Element(msg) {
  html.div([attribute.class("mb-6")], [
    html.div(
      [attribute.class("flex flex-wrap items-baseline gap-x-3 gap-y-1")],
      [
        html.h1(
          [attribute.class("text-xl font-semibold tracking-tight text-ink")],
          [
            html.text(title),
          ],
        ),
        case meta {
          Some(m) ->
            html.span([attribute.class("text-sm text-ink-subtle")], [
              html.text(m),
            ])
          None -> element.none()
        },
      ],
    ),
    case description {
      Some(d) ->
        html.p([attribute.class("mt-1 text-sm text-ink-muted")], [html.text(d)])
      None -> element.none()
    },
  ])
}

/// A heading for a group of cards within a page.
pub fn section_heading(
  title: String,
  description: Option(String),
) -> Element(msg) {
  html.div([attribute.class("mb-3")], [
    html.h2([attribute.class("text-base font-semibold text-ink")], [
      html.text(title),
    ]),
    case description {
      Some(d) ->
        html.p([attribute.class("mt-0.5 text-sm text-ink-muted")], [
          html.text(d),
        ])
      None -> element.none()
    },
  ])
}

/// A white bordered card.
pub fn card(
  attrs: List(Attribute(msg)),
  children: List(Element(msg)),
) -> Element(msg) {
  html.div(
    [attribute.class("border border-line bg-surface p-5"), ..attrs],
    children,
  )
}

/// A collapsible card (`<details>`), closed by default. Works without JS,
/// so it is usable under a `script-src 'none'` CSP.
pub fn disclosure(
  summary: String,
  description: Option(String),
  open: Bool,
  children: List(Element(msg)),
) -> Element(msg) {
  html.details(
    [
      attribute.class("group border border-line bg-surface"),
      attribute.open(open),
    ],
    [
      html.summary(
        [
          attribute.class(
            "flex cursor-pointer list-none items-center justify-between gap-3 px-5 py-4 hover:bg-surface-muted [&::-webkit-details-marker]:hidden",
          ),
        ],
        [
          html.div([], [
            html.span([attribute.class("font-medium text-ink")], [
              html.text(summary),
            ]),
            case description {
              Some(d) ->
                html.p([attribute.class("mt-0.5 text-sm text-ink-muted")], [
                  html.text(d),
                ])
              None -> element.none()
            },
          ]),
          html.span(
            [
              attribute.attribute("aria-hidden", "true"),
              attribute.class(
                "inline-block shrink-0 text-lg leading-none text-accent transition-transform group-open:rotate-45",
              ),
            ],
            [html.text("+")],
          ),
        ],
      ),
      html.div([attribute.class("border-t border-line px-5 py-5")], children),
    ],
  )
}

/// A muted placeholder for an empty list.
pub fn empty_state(message: String) -> Element(msg) {
  html.p(
    [
      attribute.class(
        " border border-dashed border-line-strong px-5 py-8 text-center text-sm text-ink-subtle",
      ),
    ],
    [html.text(message)],
  )
}

// --- Status ------------------------------------------------------------------

pub type Tone {
  Neutral
  Accent
  Success
  Warn
  Danger
}

/// A small inline label.
pub fn badge(label: String, tone: Tone) -> Element(msg) {
  html.span([attribute.class(badge_class(tone))], [html.text(label)])
}

/// A small inline label in monospace, for identifiers such as scopes.
pub fn code_badge(label: String, tone: Tone) -> Element(msg) {
  html.code([attribute.class(code_badge_class(tone))], [html.text(label)])
}

fn badge_class(tone: Tone) -> String {
  case tone {
    Neutral ->
      "inline-flex items-center border border-line bg-surface-muted px-2 py-0.5 text-xs font-medium text-ink-muted"
    Accent ->
      "inline-flex items-center border border-accent-line bg-accent-soft px-2 py-0.5 text-xs font-medium text-accent-ink"
    Success ->
      "inline-flex items-center border border-success-line bg-success-soft px-2 py-0.5 text-xs font-medium text-success-ink"
    Warn ->
      "inline-flex items-center border border-warn-line bg-warn-soft px-2 py-0.5 text-xs font-medium text-warn-ink"
    Danger ->
      "inline-flex items-center border border-danger-line bg-danger-soft px-2 py-0.5 text-xs font-medium text-danger"
  }
}

fn code_badge_class(tone: Tone) -> String {
  case tone {
    Accent ->
      "inline-flex items-center border border-accent-line bg-accent-soft px-1.5 py-0.5 font-mono text-xs text-accent-ink"
    Neutral | Success | Warn | Danger ->
      "inline-flex items-center border border-line bg-surface-muted px-1.5 py-0.5 font-mono text-xs text-ink-muted"
  }
}

/// A message box announced to assistive technology.
pub fn alert(tone: Tone, message: String) -> Element(msg) {
  let class = case tone {
    Danger ->
      "mb-6 border border-danger-line bg-danger-soft px-4 py-3 text-sm text-danger"
    Success ->
      "mb-6 border border-success-line bg-success-soft px-4 py-3 text-sm text-success-ink"
    Warn ->
      "mb-6 border border-warn-line bg-warn-soft px-4 py-3 text-sm text-warn-ink"
    Neutral | Accent ->
      "mb-6 border border-accent-line bg-accent-soft px-4 py-3 text-sm text-accent-ink"
  }
  html.div([attribute.role("alert"), attribute.class(class)], [
    html.text(message),
  ])
}

// --- Forms -------------------------------------------------------------------

/// Class for text inputs and selects.
pub const input_class =
  "w-full border border-line-strong bg-surface px-3 py-2 text-sm text-ink placeholder:text-ink-subtle focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20"

/// Class for monospace textareas (URIs and the like).
pub const textarea_mono_class =
  "w-full border border-line-strong bg-surface px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-subtle focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20"

/// The hidden CSRF token field every POST form needs.
pub fn csrf_input(token: String) -> Element(msg) {
  html.input([
    attribute.type_("hidden"),
    attribute.name(csrf.form_field_name),
    attribute.value(token),
  ])
}

/// A labelled form field.
pub fn field(
  label: String,
  for: String,
  control: Element(msg),
) -> Element(msg) {
  html.div([attribute.class("flex flex-col gap-1.5")], [
    html.label([attribute.for(for), attribute.class("font-medium text-ink")], [
      html.text(label),
    ]),
    control,
  ])
}

/// A group of checkbox chips under a label.
pub fn checkbox_group(
  label: String,
  name: String,
  options: List(#(String, Bool)),
) -> Element(msg) {
  html.fieldset([attribute.class("flex flex-col gap-1.5")], [
    html.legend([attribute.class("mb-1.5 font-medium text-ink")], [
      html.text(label),
    ]),
    html.div(
      [attribute.class("flex flex-wrap gap-2")],
      list.map(options, fn(opt) { checkbox_chip(name, opt.0, opt.1) }),
    ),
  ])
}

fn checkbox_chip(name: String, value: String, checked: Bool) -> Element(msg) {
  html.label(
    [
      attribute.class(
        "inline-flex cursor-pointer items-center gap-2 border border-line-strong bg-surface px-2.5 py-1.5 font-mono text-xs text-ink hover:border-accent has-[:checked]:border-accent has-[:checked]:bg-accent-soft has-[:checked]:text-accent-ink",
      ),
    ],
    [
      html.input([
        attribute.type_("checkbox"),
        attribute.name(name),
        attribute.value(value),
        attribute.checked(checked),
        attribute.class("accent-accent"),
      ]),
      html.span([], [html.text(value)]),
    ],
  )
}

// --- Buttons -----------------------------------------------------------------

/// The main action of a form.
pub fn button_primary(
  attrs: List(Attribute(msg)),
  label: String,
) -> Element(msg) {
  html.button(
    [
      attribute.class(
        "inline-flex cursor-pointer items-center justify-center bg-accent px-4 py-2 text-sm font-medium text-white shadow-sm hover:bg-accent-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
      ),
      ..attrs
    ],
    [html.text(label)],
  )
}

/// A secondary action.
pub fn button_secondary(
  attrs: List(Attribute(msg)),
  label: String,
) -> Element(msg) {
  html.button(
    [
      attribute.class(
        "inline-flex cursor-pointer items-center justify-center border border-line-strong bg-surface px-3 py-1.5 text-sm font-medium text-ink hover:border-accent hover:text-accent-ink focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
      ),
      ..attrs
    ],
    [html.text(label)],
  )
}

/// A quiet destructive action (delete, revoke).
pub fn button_danger_quiet(
  attrs: List(Attribute(msg)),
  label: String,
) -> Element(msg) {
  html.button(
    [
      attribute.class(
        "cursor-pointer px-2 py-1 text-sm text-ink-subtle hover:bg-danger-soft hover:text-danger focus-visible:outline-2 focus-visible:outline-danger",
      ),
      ..attrs
    ],
    [html.text(label)],
  )
}
