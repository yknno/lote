import gleam/bit_array
import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/set.{type Set}
import gleam/string
import gleam/uri
import lote/auth.{type Auth}
import lote/auth/session
import lote/auth/user.{type AuthUser}
import lote/oidc.{type Oidc}
import lote/oidc/cimd
import lote/oidc/client.{type Client}
import lote/oidc/grant
import lote/oidc/pkce
import lote/oidc/scope.{type Scope}
import lote/oidc/token
import lote/rate_limit
import lote/web/auth/return_to
import lote/web/client_ip
import lote/web/guard
import lote/web/http_rate_limit
import lote/web/oidc/authorize_view.{ConsentParams}
import lote/web/rate_policy
import wisp

const authorize_csp =
  "default-src 'self'; script-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"

type PreRedirectValidated {
  PreRedirectValidated(
    client: Client,
    redirect_uri: String,
    state: Option(String),
  )
}

type PostRedirectValidated {
  PostRedirectValidated(
    requested_scopes: Set(Scope),
    code_challenge: String,
    code_challenge_method: String,
    audience: String,
    resource: Option(String),
    nonce: Option(String),
  )
}

type PromptMode {
  PromptDefault
  PromptConsent
  PromptNone
}

pub fn handle_request(
  req: wisp.Request,
  auth_ctx: Auth,
  oidc_ctx: Oidc,
) -> wisp.Response {
  handle_request_with_ip(req, auth_ctx, oidc_ctx, "127.0.0.1")
}

pub fn handle_request_with_ip(
  req: wisp.Request,
  auth_ctx: Auth,
  oidc_ctx: Oidc,
  client_ip: String,
) -> wisp.Response {
  let is_head = request.get_header(req, "x-original-method") == Ok("HEAD")
  let resp = case req.method, is_head {
    _, True -> wisp.method_not_allowed([http.Get, http.Post])
    http.Get, False -> handle_get(req, auth_ctx, oidc_ctx, client_ip)
    http.Post, False -> handle_post(req, auth_ctx, oidc_ctx, client_ip)
    _, False -> wisp.method_not_allowed([http.Get, http.Post])
  }

  with_security_headers(resp)
}

pub fn build_redirect_url(
  base_redirect_uri: String,
  extra_params: List(#(String, String)),
) -> String {
  let base = case string.split_once(base_redirect_uri, "#") {
    Ok(#(before_hash, _)) -> before_hash
    Error(_) -> base_redirect_uri
  }
  let encoded_extra = uri.query_to_string(extra_params)
  case encoded_extra {
    "" -> base
    _ ->
      case uri.parse(base) {
        Ok(parsed) ->
          case parsed.query {
            None -> base <> "?" <> encoded_extra
            Some("") -> base <> encoded_extra
            Some(_) ->
              case string.ends_with(base, "&") {
                True -> base <> encoded_extra
                False -> base <> "&" <> encoded_extra
              }
          }
        Error(_) ->
          case string.contains(base, "?") {
            True -> base <> "&" <> encoded_extra
            False -> base <> "?" <> encoded_extra
          }
      }
  }
}

pub fn build_error_redirect(
  redirect_uri: String,
  error: String,
  error_description: Option(String),
  state: Option(String),
  issuer: String,
) -> String {
  let params =
    [#("error", error)]
    |> append_optional_param("error_description", error_description)
    |> list.append([#("iss", issuer)])
    |> append_optional_param("state", state)

  build_redirect_url(redirect_uri, params)
}

fn build_success_redirect(
  redirect_uri: String,
  code: String,
  state: Option(String),
  issuer: String,
) -> String {
  let params =
    [#("code", code), #("iss", issuer)]
    |> append_optional_param("state", state)

  build_redirect_url(redirect_uri, params)
}

fn append_optional_param(
  params: List(#(String, String)),
  key: String,
  value: Option(String),
) -> List(#(String, String)) {
  case value {
    Some(v) if v != "" -> list.append(params, [#(key, v)])
    _ -> params
  }
}

fn handle_get(
  req: wisp.Request,
  auth_ctx: Auth,
  oidc_ctx: Oidc,
  client_ip: String,
) -> wisp.Response {
  use params <- guard.ok_or_response(parse_get_query(req))
  use pre <- guard.ok_or_response(validate_pre_redirect(
    oidc_ctx,
    params,
    client_ip,
  ))
  use validated <- guard.ok_or_response(validate_oauth_params(
    oidc_ctx,
    pre,
    params,
  ))
  use prompt_mode <- guard.ok_or_response(
    parse_prompt_mode(list.key_find(params, "prompt"))
    |> result.map_error(redirect_error(oidc_ctx, pre, _)),
  )
  case session.current_session(req, auth_ctx.db, auth_ctx.secret_key_base) {
    Some(active) ->
      handle_authenticated_get(
        req,
        auth_ctx,
        oidc_ctx,
        active.user,
        pre,
        validated,
        prompt_mode,
      )
    None -> handle_anonymous_get(req, oidc_ctx, pre, prompt_mode)
  }
}

/// Without a session the user logs in first and comes back to the same
/// authorization request, unless `prompt=none` forbids showing any page.
fn handle_anonymous_get(
  req: wisp.Request,
  oidc_ctx: Oidc,
  pre: PreRedirectValidated,
  prompt_mode: PromptMode,
) -> wisp.Response {
  case prompt_mode {
    PromptNone -> redirect_error(oidc_ctx, pre, "login_required")
    PromptDefault | PromptConsent -> {
      let target = case req.query {
        Some(q) if q != "" -> "/oidc/authorize?" <> q
        _ -> "/oidc/authorize"
      }
      // return_to に収まらない（主に上限バイト長を超える）リクエストを
      // そのままログインへ送ると、ログイン後に `/` へ着地して認可フローが
      // 失われる。redirect_uri は検証済みなので、クライアントへ明示的に
      // invalid_request を返す。
      case return_to.sanitize(Some(target)) {
        Some(safe_target) ->
          wisp.redirect(to: return_to.login_redirect_path(safe_target))
        None ->
          wisp.redirect(to: build_error_redirect(
            pre.redirect_uri,
            "invalid_request",
            Some("Authorization request is too long to resume after login"),
            pre.state,
            oidc_ctx.issuer,
          ))
      }
    }
  }
}

fn handle_authenticated_get(
  req: wisp.Request,
  auth_ctx: Auth,
  oidc_ctx: Oidc,
  auth_user: AuthUser,
  pre: PreRedirectValidated,
  validated: PostRedirectValidated,
  prompt_mode: PromptMode,
) -> wisp.Response {
  use _ <- guard.ok_or_response(validate_client_visibility(
    oidc_ctx,
    pre,
    auth_user.id,
  ))
  use found <- guard.ok_or_internal_error(
    grant.find_consent_for_audience(
      oidc_ctx.db,
      auth_user.id,
      pre.client.id,
      validated.audience,
      oidc_ctx.issuer,
    ),
    "look up consent",
  )
  let existing_scopes = case found {
    Some(#(_, _, s)) -> set.intersection(s, pre.client.allowed_scopes)
    None -> set.new()
  }
  let covered = scope.is_subset(validated.requested_scopes, existing_scopes)

  // prompt=consent always shows the consent screen. Otherwise a stored
  // consent that covers every requested scope is reused without UI; when
  // there is none, prompt=none must fail rather than show a page.
  case prompt_mode, found {
    PromptConsent, _ ->
      render_consent(
        req,
        auth_ctx,
        oidc_ctx,
        auth_user,
        pre,
        validated,
        existing_scopes,
      )
    _, Some(#(consent_id, _, _)) if covered -> {
      use <- http_rate_limit.require_user_write(
        auth_ctx.rate_limiter,
        auth_user.id,
      )
      issue_code_and_redirect(req, oidc_ctx, consent_id, pre, validated)
    }
    PromptNone, _ -> redirect_error(oidc_ctx, pre, "consent_required")
    PromptDefault, _ ->
      render_consent(
        req,
        auth_ctx,
        oidc_ctx,
        auth_user,
        pre,
        validated,
        existing_scopes,
      )
  }
}

fn handle_post(
  req: wisp.Request,
  auth_ctx: Auth,
  oidc_ctx: Oidc,
  client_ip: String,
) -> wisp.Response {
  use form <- guard.require_csrf_form(req, auth_ctx)
  use active <- guard.require_session(req, auth_ctx)
  use pre <- guard.ok_or_response(validate_pre_redirect(
    oidc_ctx,
    form.values,
    client_ip,
  ))
  use _ <- guard.ok_or_response(validate_client_visibility(
    oidc_ctx,
    pre,
    active.user.id,
  ))
  use validated <- guard.ok_or_response(validate_oauth_params(
    oidc_ctx,
    pre,
    form.values,
  ))
  case list.key_find(form.values, "decision") {
    Ok("approve") ->
      approve(req, auth_ctx, oidc_ctx, active.user, pre, validated)
    Ok("deny") -> redirect_error(oidc_ctx, pre, "access_denied")
    _ -> redirect_error(oidc_ctx, pre, "invalid_request")
  }
}

/// Records the user's approval on the consent screen and issues a code.
fn approve(
  req: wisp.Request,
  auth_ctx: Auth,
  oidc_ctx: Oidc,
  auth_user: AuthUser,
  pre: PreRedirectValidated,
  validated: PostRedirectValidated,
) -> wisp.Response {
  use <- http_rate_limit.require_user_write(auth_ctx.rate_limiter, auth_user.id)
  let recorded = case validated.audience == oidc_ctx.issuer {
    True ->
      grant.upsert_consent(
        oidc_ctx.db,
        auth_user.id,
        pre.client.id,
        validated.requested_scopes,
      )
      |> result.map(fn(r) { r.0 })
    False ->
      grant.ensure_consent_row(oidc_ctx.db, auth_user.id, pre.client.id)
      |> result.map(fn(r) { r.0 })
  }
  use consent_id <- guard.ok_or_internal_error(recorded, "record consent")
  issue_code_and_redirect(req, oidc_ctx, consent_id, pre, validated)
}

fn issue_code_and_redirect(
  req: wisp.Request,
  oidc_ctx: Oidc,
  consent_id: Int,
  pre: PreRedirectValidated,
  validated: PostRedirectValidated,
) -> wisp.Response {
  let user_agent = request.get_header(req, "user-agent") |> result.unwrap("")
  use #(raw_code, _grant_public_id) <- guard.ok_or_internal_error(
    token.issue_authorization_code(
      oidc_ctx.db,
      consent_id,
      validated.requested_scopes,
      validated.audience,
      pre.redirect_uri,
      validated.code_challenge,
      validated.nonce,
      user_agent,
    ),
    "issue authorization code",
  )
  wisp.redirect(to: build_success_redirect(
    pre.redirect_uri,
    raw_code,
    pre.state,
    oidc_ctx.issuer,
  ))
}

/// Sends `error` back to the client's verified redirect URI (RFC 6749
/// §4.1.2.1), together with `iss` and the client's `state`.
fn redirect_error(
  oidc_ctx: Oidc,
  pre: PreRedirectValidated,
  error: String,
) -> wisp.Response {
  wisp.redirect(to: build_error_redirect(
    pre.redirect_uri,
    error,
    None,
    pre.state,
    oidc_ctx.issuer,
  ))
}

fn render_consent(
  req: wisp.Request,
  auth_ctx: Auth,
  oidc_ctx: Oidc,
  auth_user: AuthUser,
  pre: PreRedirectValidated,
  validated: PostRedirectValidated,
  existing_scopes: Set(Scope),
) -> wisp.Response {
  use csrf_token <- guard.with_csrf_token(req, auth_ctx)
  authorize_view.consent_page(ConsentParams(
    current_user: auth_user,
    client: pre.client,
    redirect_uri: pre.redirect_uri,
    requested_scopes: validated.requested_scopes,
    existing_scopes:,
    audience: validated.audience,
    default_issuer: oidc_ctx.issuer,
    code_challenge: validated.code_challenge,
    code_challenge_method: validated.code_challenge_method,
    state: pre.state,
    resource: validated.resource,
    nonce: validated.nonce,
    csrf_token:,
  ))
}

fn parse_get_query(
  req: wisp.Request,
) -> Result(List(#(String, String)), wisp.Response) {
  case req.query {
    None | Some("") -> Ok([])
    Some(raw) ->
      case uri.parse_query(raw) {
        Ok(params) -> Ok(params)
        Error(_) ->
          Error(authorize_view.error_page(
            "Invalid Authorization Request",
            "Malformed query parameters",
            400,
          ))
      }
  }
}

fn validate_pre_redirect(
  oidc_ctx: Oidc,
  params: List(#(String, String)),
  client_ip: String,
) -> Result(PreRedirectValidated, wisp.Response) {
  use _ <- result.try(case has_duplicate_keys(params, set.new()) {
    True ->
      Error(authorize_view.error_page(
        "Invalid Authorization Request",
        "Duplicate parameter",
        400,
      ))
    False -> Ok(Nil)
  })

  use client_id <- result.try(case list.key_find(params, "client_id") {
    Ok(cid) if cid != "" -> Ok(cid)
    _ ->
      Error(authorize_view.error_page(
        "Invalid Authorization Request",
        "Invalid client",
        400,
      ))
  })

  use found_client <- result.try(resolve_authorize_client(
    oidc_ctx,
    client_id,
    client_ip,
  ))

  use redirect_uri <- result.try(case list.key_find(params, "redirect_uri") {
    Ok(uri_str) if uri_str != "" ->
      case client.matches_redirect_uri(found_client, uri_str) {
        True -> Ok(uri_str)
        False ->
          Error(authorize_view.error_page(
            "Invalid Authorization Request",
            "Invalid redirect_uri",
            400,
          ))
      }
    _ ->
      Error(authorize_view.error_page(
        "Invalid Authorization Request",
        "Invalid redirect_uri",
        400,
      ))
  })

  use state <- result.map(validate_state(params))
  PreRedirectValidated(client: found_client, redirect_uri:, state:)
}

fn resolve_authorize_client(
  oidc_ctx: Oidc,
  client_id: String,
  client_ip: String,
) -> Result(Client, wisp.Response) {
  case cimd.is_cimd_client_id(client_id) {
    True -> {
      let ip_bucket = client_ip.rate_limit_bucket(client_ip)
      let on_network_fetch = fn() {
        case
          rate_limit.check(
            oidc_ctx.rate_limiter,
            rate_policy.cimd_fetch_ip_key(ip_bucket),
            rate_policy.cimd_fetch_ip_policy,
          )
        {
          rate_limit.Allowed(_) -> Ok(Nil)
          rate_limit.Limited(retry_after_seconds:) ->
            Error(
              authorize_view.error_page(
                "Too Many Requests",
                "Too many client metadata lookups. Please try again shortly.",
                429,
              )
              |> response.set_header(
                "retry-after",
                int.to_string(retry_after_seconds),
              ),
            )
        }
      }

      case
        cimd.resolve_client(
          oidc_ctx.db,
          oidc_ctx.cimd_fetcher,
          client_id,
          on_network_fetch,
        )
      {
        Error(rate_limit_resp) -> Error(rate_limit_resp)
        Ok(Ok(resolved_client)) -> Ok(resolved_client)
        Ok(Error(cimd.DatabaseError)) -> Error(wisp.internal_server_error())
        Ok(Error(_)) ->
          Error(authorize_view.error_page(
            "Invalid Authorization Request",
            "Unable to verify client metadata document",
            400,
          ))
      }
    }

    False ->
      case client.find_by_client_id(oidc_ctx.db, client_id) {
        Error(_) -> Error(wisp.internal_server_error())
        Ok(None) ->
          Error(authorize_view.error_page(
            "Invalid Authorization Request",
            "Invalid client",
            400,
          ))
        Ok(Some(c)) ->
          case c.kind {
            client.ConfidentialApp | client.PublicApp -> Ok(c)
            client.SubordinateBot | client.Cimd ->
              Error(authorize_view.error_page(
                "Invalid Authorization Request",
                "This client does not support interactive authorization",
                400,
              ))
          }
      }
  }
}

fn validate_state(
  params: List(#(String, String)),
) -> Result(Option(String), wisp.Response) {
  case list.key_find(params, "state") {
    Error(_) | Ok("") -> Ok(None)
    Ok(raw) ->
      case bit_array.byte_size(<<raw:utf8>>) <= 512 && is_printable_ascii(raw) {
        True -> Ok(Some(raw))
        False ->
          Error(authorize_view.error_page(
            "Invalid Authorization Request",
            "Invalid state parameter",
            400,
          ))
      }
  }
}

fn validate_client_visibility(
  oidc_ctx: Oidc,
  pre: PreRedirectValidated,
  user_id: Int,
) -> Result(Nil, wisp.Response) {
  case
    pre.client.visibility == client.Private
    && pre.client.owner_user_id != Some(user_id)
  {
    True -> Error(redirect_error(oidc_ctx, pre, "access_denied"))
    False -> Ok(Nil)
  }
}

fn validate_oauth_params(
  oidc_ctx: Oidc,
  pre: PreRedirectValidated,
  params: List(#(String, String)),
) -> Result(PostRedirectValidated, wisp.Response) {
  let err_redirect = redirect_error(oidc_ctx, pre, _)

  use _ <- result.try(case list.key_find(params, "response_type") {
    Ok("code") -> Ok(Nil)
    Error(_) | Ok("") -> Error(err_redirect("invalid_request"))
    Ok(_) -> Error(err_redirect("unsupported_response_type"))
  })

  use _ <- result.try(case list.key_find(params, "response_mode") {
    Error(_) | Ok("query") -> Ok(Nil)
    Ok(_) -> Error(err_redirect("invalid_request"))
  })

  use _ <- result.try(case list.key_find(params, "request") {
    Error(_) -> Ok(Nil)
    Ok(_) -> Error(err_redirect("request_not_supported"))
  })

  use _ <- result.try(case list.key_find(params, "request_uri") {
    Error(_) -> Ok(Nil)
    Ok(_) -> Error(err_redirect("request_uri_not_supported"))
  })

  use _ <- result.try(case list.key_find(params, "registration") {
    Error(_) -> Ok(Nil)
    Ok(_) -> Error(err_redirect("registration_not_supported"))
  })

  use _ <- result.try(
    case list.key_find(params, "claims"), list.key_find(params, "max_age") {
      Error(_), Error(_) -> Ok(Nil)
      _, _ -> Error(err_redirect("invalid_request"))
    },
  )

  use code_challenge_method <- result.try(
    case
      list.key_find(params, "code_challenge_method") == Ok(pkce.s256_method)
    {
      True -> Ok(pkce.s256_method)
      False -> Error(err_redirect("invalid_request"))
    },
  )

  use code_challenge <- result.try(
    case list.key_find(params, "code_challenge") {
      Ok(cc) ->
        case pkce.is_valid_s256_challenge(cc) {
          True -> Ok(cc)
          False -> Error(err_redirect("invalid_request"))
        }
      Error(_) -> Error(err_redirect("invalid_request"))
    },
  )

  use requested_scopes <- result.try(case list.key_find(params, "scope") {
    Error(_) -> Error(err_redirect("invalid_scope"))
    Ok(raw_scope) ->
      case string.trim(raw_scope) {
        "" -> Error(err_redirect("invalid_scope"))
        trimmed ->
          case scope.parse_space_delimited(trimmed) {
            Error(_) -> Error(err_redirect("invalid_scope"))
            Ok(parsed_scopes) ->
              case
                !set.is_empty(parsed_scopes)
                && scope.is_subset(parsed_scopes, pre.client.allowed_scopes)
              {
                True -> Ok(parsed_scopes)
                False -> Error(err_redirect("invalid_scope"))
              }
          }
      }
  })

  let resource = optional_non_empty_param(params, "resource")
  use audience <- result.try(
    case token.normalize_audience(resource, oidc_ctx.issuer) {
      Ok(aud) -> Ok(aud)
      Error(Nil) -> Error(err_redirect("invalid_target"))
    },
  )

  use nonce <- result.map(case list.key_find(params, "nonce") {
    Error(_) | Ok("") -> Ok(None)
    Ok(raw_nonce) ->
      case
        bit_array.byte_size(<<raw_nonce:utf8>>) <= 512
        && !has_control_chars(raw_nonce)
      {
        True -> Ok(Some(raw_nonce))
        False -> Error(err_redirect("invalid_request"))
      }
  })

  PostRedirectValidated(
    requested_scopes:,
    code_challenge:,
    code_challenge_method:,
    audience:,
    resource:,
    nonce:,
  )
}

fn parse_prompt_mode(
  raw_prompt: Result(String, Nil),
) -> Result(PromptMode, String) {
  case raw_prompt {
    Error(_) -> Ok(PromptDefault)
    Ok(raw) -> {
      let tokens =
        raw
        |> string.split(" ")
        |> list.filter(fn(t) { t != "" })
      let all_known =
        list.all(tokens, fn(t) {
          t == "none" || t == "consent" || t == "login" || t == "select_account"
        })
      case tokens, all_known {
        [], _ | _, False -> Error("invalid_request")
        ["none"], True -> Ok(PromptNone)
        _, True ->
          case list.contains(tokens, "none") {
            True -> Error("invalid_request")
            False ->
              case list.contains(tokens, "select_account") {
                True -> Error("account_selection_required")
                False ->
                  case list.contains(tokens, "login") {
                    True -> Error("login_required")
                    False -> Ok(PromptConsent)
                  }
              }
          }
      }
    }
  }
}

fn has_duplicate_keys(
  params: List(#(String, String)),
  seen: Set(String),
) -> Bool {
  case params {
    [] -> False
    [#(k, _), ..rest] ->
      case set.contains(seen, k) {
        True -> True
        False -> has_duplicate_keys(rest, set.insert(seen, k))
      }
  }
}

fn optional_non_empty_param(
  params: List(#(String, String)),
  key: String,
) -> Option(String) {
  case list.key_find(params, key) {
    Ok(val) if val != "" -> Some(val)
    _ -> None
  }
}

fn is_printable_ascii(s: String) -> Bool {
  s
  |> string.to_utf_codepoints
  |> list.all(fn(cp) {
    case string.utf_codepoint_to_int(cp) {
      byte if byte >= 0x20 && byte <= 0x7E -> True
      _ -> False
    }
  })
}

fn has_control_chars(s: String) -> Bool {
  s
  |> string.to_utf_codepoints
  |> list.any(fn(cp) {
    case string.utf_codepoint_to_int(cp) {
      byte if byte <= 0x1F || byte == 0x7F -> True
      _ -> False
    }
  })
}

fn with_security_headers(resp: wisp.Response) -> wisp.Response {
  let base =
    resp
    |> response.set_header("cache-control", "no-store")
    |> response.set_header("x-frame-options", "DENY")
    |> response.set_header("referrer-policy", "same-origin")

  case should_set_authorize_csp(base) {
    True -> response.set_header(base, "content-security-policy", authorize_csp)
    False -> base
  }
}

fn should_set_authorize_csp(resp: wisp.Response) -> Bool {
  case response.get_header(resp, "content-type") {
    Ok("text/html" <> _) -> True
    _ -> resp.status == 400 || resp.status == 403 || resp.status == 429
  }
}
