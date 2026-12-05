import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/float
import gleam/http
import gleam/http/response
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/time/calendar
import gleam/time/timestamp.{type Timestamp}
import lote/db/post_repo.{type PostRow}
import lote/db/uuid
import lote/oidc.{type Oidc, type Principal}
import lote/oidc/scope
import lote/realtime/pubsub.{type PubSub}
import lote/web/components/timeline
import lote/web/cors
import lote/web/oidc/bearer
import lote/web/oidc/discovery_handler
import wisp

pub const modern_protocol_version = "2026-07-28"

pub const legacy_2025_11_25 = "2025-11-25"

pub const legacy_2025_06_18 = "2025-06-18"

pub const legacy_2025_03_26 = "2025-03-26"

pub const supported_versions = [
  modern_protocol_version,
  legacy_2025_11_25,
  legacy_2025_06_18,
  legacy_2025_03_26,
]

pub const error_parse = -32_700

pub const error_invalid_request = -32_600

pub const error_method_not_found = -32_601

pub const error_invalid_params = -32_602

pub const error_internal = -32_603

pub const error_header_mismatch = -32_020

pub const error_unsupported_protocol_version = -32_022

const server_name = "lote"

const server_version = "1.0.0"

const server_instructions =
  "lote micropost server. All tool invocations execute on behalf of the authenticated personal account."

const discover_ttl_ms = 3_600_000

const tools_list_ttl_ms = 300_000

const default_limit = 20

const max_limit = 50

const max_mcp_payload_bytes = 65_536

const meta_protocol_version_key = "io.modelcontextprotocol/protocolVersion"

const meta_client_capabilities_key = "io.modelcontextprotocol/clientCapabilities"

const meta_client_info_key = "io.modelcontextprotocol/clientInfo"

const meta_server_info_key = "io.modelcontextprotocol/serverInfo"

type RpcId {
  StringId(String)
  IntId(Int)
}

type ProtocolEra {
  Modern20260728
  Legacy20251125
  Legacy20250618
  Legacy20250326
}

type SingleHeader {
  HeaderMissing
  HeaderSingle(String)
  HeaderDuplicate
}

pub fn handle_request(
  req: wisp.Request,
  segments: List(String),
  oidc_ctx: Oidc,
  post_pubsub: PubSub(timeline.PostEvent),
) -> wisp.Response {
  case segments {
    [] ->
      case req.method {
        http.Options ->
          case
            cors.preflight_response(
              cors.inspect_origin(req),
              "POST, OPTIONS",
              "authorization, content-type, accept, mcp-protocol-version, mcp-method, mcp-name",
            )
          {
            Ok(preflight) -> preflight
            Error(Nil) -> forbidden_origin_response()
          }
        http.Post -> handle_post(req, oidc_ctx, post_pubsub)
        _ -> method_not_allowed_post()
      }
    _ ->
      json.object([#("error", json.string("not_found"))])
      |> json.to_string
      |> wisp.json_response(404)
  }
}

fn forbidden_origin_response() -> wisp.Response {
  jsonrpc_error_response(
    403,
    None,
    error_invalid_request,
    "Invalid Origin header",
    None,
  )
}

fn method_not_allowed_post() -> wisp.Response {
  json.object([#("error", json.string("method_not_allowed"))])
  |> json.to_string
  |> wisp.json_response(405)
  |> response.set_header("allow", "POST")
}

fn handle_post(
  req: wisp.Request,
  oidc_ctx: Oidc,
  post_pubsub: PubSub(timeline.PostEvent),
) -> wisp.Response {
  let mcp_url = discovery_handler.mcp_resource_url(oidc_ctx.issuer)
  let mcp_meta_url =
    discovery_handler.mcp_resource_metadata_url(oidc_ctx.issuer)

  use principal <- bearer.authenticate_for_resource_with_origin_rejection(
    req,
    oidc_ctx,
    mcp_meta_url,
    [mcp_url, oidc_ctx.issuer],
    forbidden_origin_response,
  )

  use <- require_acceptable_response_media(req)
  use <- require_json_content_type(req)
  use body_text <- read_utf8_body(req)

  case json.parse(body_text, decode.dynamic) {
    Error(_) ->
      jsonrpc_error_response(400, None, error_parse, "Parse error", None)

    Ok(raw_dyn) ->
      case decode.run(raw_dyn, decode.dict(decode.string, decode.dynamic)) {
        Error(_) ->
          jsonrpc_error_response(
            400,
            None,
            error_invalid_request,
            "Invalid Request: expected JSON object",
            None,
          )

        Ok(top) ->
          dispatch_envelope(
            req,
            top,
            principal,
            oidc_ctx,
            mcp_meta_url,
            post_pubsub,
          )
      }
  }
}

fn dispatch_envelope(
  req: wisp.Request,
  top: Dict(String, Dynamic),
  principal: Principal,
  oidc_ctx: Oidc,
  mcp_meta_url: String,
  post_pubsub: PubSub(timeline.PostEvent),
) -> wisp.Response {
  case dict.has_key(top, "result") || dict.has_key(top, "error") {
    True ->
      jsonrpc_error_response(
        400,
        None,
        error_invalid_request,
        "Invalid Request: client must not send JSON-RPC responses",
        None,
      )

    False ->
      case parse_optional_id_field(top) {
        Error(Nil) ->
          jsonrpc_error_response(
            400,
            None,
            error_invalid_request,
            "Invalid Request: id must be a string or integer",
            None,
          )

        Ok(maybe_id) ->
          case parse_string_field(top, "jsonrpc") {
            Ok("2.0") ->
              case parse_non_empty_string_field(top, "method") {
                Error(Nil) ->
                  jsonrpc_error_response(
                    400,
                    maybe_id,
                    error_invalid_request,
                    "Invalid Request: method must be a non-empty string",
                    None,
                  )

                Ok(method) ->
                  case parse_optional_object_field(top, "params") {
                    Error(Nil) ->
                      jsonrpc_error_response(
                        400,
                        maybe_id,
                        error_invalid_params,
                        "Invalid params: expected JSON object",
                        None,
                      )

                    Ok(params_opt) -> {
                      let params_map = option.unwrap(params_opt, dict.new())
                      validate_headers_and_dispatch(
                        req,
                        maybe_id,
                        method,
                        params_map,
                        principal,
                        oidc_ctx,
                        mcp_meta_url,
                        post_pubsub,
                      )
                    }
                  }
              }

            _ ->
              jsonrpc_error_response(
                400,
                maybe_id,
                error_invalid_request,
                "Invalid Request: jsonrpc must be \"2.0\"",
                None,
              )
          }
      }
  }
}

fn validate_headers_and_dispatch(
  req: wisp.Request,
  maybe_id: Option(RpcId),
  method: String,
  params_map: Dict(String, Dynamic),
  principal: Principal,
  oidc_ctx: Oidc,
  mcp_meta_url: String,
  post_pubsub: PubSub(timeline.PostEvent),
) -> wisp.Response {
  let proto_hdr = lookup_single_header(req, "mcp-protocol-version")
  let method_hdr = lookup_single_header(req, "mcp-method")
  let name_hdr = lookup_single_header(req, "mcp-name")

  case proto_hdr, method_hdr, name_hdr {
    HeaderDuplicate, _, _ | _, HeaderDuplicate, _ | _, _, HeaderDuplicate ->
      jsonrpc_error_response(
        400,
        maybe_id,
        error_header_mismatch,
        "Header mismatch: duplicate MCP metadata header",
        None,
      )

    _, _, _ ->
      case validate_if_present_plain_header(proto_hdr) {
        Error(Nil) ->
          jsonrpc_error_response(
            400,
            maybe_id,
            error_header_mismatch,
            "Header mismatch: invalid MCP-Protocol-Version header value",
            None,
          )

        Ok(header_proto_opt) ->
          case validate_if_present_method_header(method_hdr, method) {
            Error(Nil) ->
              jsonrpc_error_response(
                400,
                maybe_id,
                error_header_mismatch,
                "Header mismatch: Mcp-Method header does not match request method",
                None,
              )

            Ok(has_matching_method_hdr) ->
              case parse_optional_object_field(params_map, "_meta") {
                Error(Nil) ->
                  jsonrpc_error_response(
                    400,
                    maybe_id,
                    error_invalid_params,
                    "Invalid params: _meta must be an object",
                    None,
                  )

                Ok(meta_opt) ->
                  case extract_meta_protocol_version(meta_opt) {
                    Error(Nil) ->
                      jsonrpc_error_response(
                        400,
                        maybe_id,
                        error_invalid_params,
                        "Invalid params: _meta protocolVersion must be a string",
                        None,
                      )

                    Ok(body_proto_opt) ->
                      case maybe_id {
                        None ->
                          handle_notification(
                            header_proto_opt,
                            body_proto_opt,
                            principal,
                            oidc_ctx,
                          )

                        Some(rpc_id) ->
                          dispatch_request(
                            rpc_id,
                            method,
                            params_map,
                            meta_opt,
                            header_proto_opt,
                            body_proto_opt,
                            has_matching_method_hdr,
                            name_hdr,
                            principal,
                            oidc_ctx,
                            mcp_meta_url,
                            post_pubsub,
                          )
                      }
                  }
              }
          }
      }
  }
}

fn handle_notification(
  header_proto_opt: Option(String),
  body_proto_opt: Option(String),
  principal: Principal,
  oidc_ctx: Oidc,
) -> wisp.Response {
  case body_proto_opt, header_proto_opt {
    Some(bpv), Some(hpv) if bpv != hpv ->
      jsonrpc_error_response(
        400,
        None,
        error_header_mismatch,
        "Header mismatch: MCP-Protocol-Version header does not match _meta",
        None,
      )

    Some(_), None ->
      jsonrpc_error_response(
        400,
        None,
        error_header_mismatch,
        "Header mismatch: missing MCP-Protocol-Version header",
        None,
      )

    Some(bpv), _ ->
      case list.contains(supported_versions, bpv) {
        False -> unsupported_version_response(None, bpv)
        True ->
          bearer.enforce_rate_limit(
            oidc_ctx.rate_limiter,
            principal,
            bearer.Read,
            fn() { wisp.response(202) },
          )
      }

    None, Some(hpv) ->
      case list.contains(supported_versions, hpv) {
        False -> unsupported_version_response(None, hpv)
        True ->
          bearer.enforce_rate_limit(
            oidc_ctx.rate_limiter,
            principal,
            bearer.Read,
            fn() { wisp.response(202) },
          )
      }

    None, None ->
      bearer.enforce_rate_limit(
        oidc_ctx.rate_limiter,
        principal,
        bearer.Read,
        fn() { wisp.response(202) },
      )
  }
}

fn dispatch_request(
  rpc_id: RpcId,
  method: String,
  params_map: Dict(String, Dynamic),
  meta_opt: Option(Dict(String, Dynamic)),
  header_proto_opt: Option(String),
  body_proto_opt: Option(String),
  has_matching_method_hdr: Bool,
  name_hdr: SingleHeader,
  principal: Principal,
  oidc_ctx: Oidc,
  mcp_meta_url: String,
  post_pubsub: PubSub(timeline.PostEvent),
) -> wisp.Response {
  let is_modern =
    option.is_some(body_proto_opt)
    || header_proto_opt == Some(modern_protocol_version)
    || method == "server/discover"

  case is_modern {
    True ->
      dispatch_modern_request(
        rpc_id,
        method,
        params_map,
        meta_opt,
        header_proto_opt,
        body_proto_opt,
        has_matching_method_hdr,
        name_hdr,
        principal,
        oidc_ctx,
        mcp_meta_url,
        post_pubsub,
      )

    False ->
      dispatch_legacy_request(
        rpc_id,
        method,
        params_map,
        header_proto_opt,
        name_hdr,
        principal,
        oidc_ctx,
        mcp_meta_url,
        post_pubsub,
      )
  }
}

fn dispatch_modern_request(
  rpc_id: RpcId,
  method: String,
  params_map: Dict(String, Dynamic),
  meta_opt: Option(Dict(String, Dynamic)),
  header_proto_opt: Option(String),
  body_proto_opt: Option(String),
  has_matching_method_hdr: Bool,
  name_hdr: SingleHeader,
  principal: Principal,
  oidc_ctx: Oidc,
  mcp_meta_url: String,
  post_pubsub: PubSub(timeline.PostEvent),
) -> wisp.Response {
  case body_proto_opt, header_proto_opt {
    Some(bpv), Some(hpv) if bpv == hpv ->
      case has_matching_method_hdr {
        False ->
          jsonrpc_error_response(
            400,
            Some(rpc_id),
            error_header_mismatch,
            "Header mismatch: Mcp-Method header is required and must match method",
            None,
          )

        True ->
          case validate_modern_mcp_name_header(method, params_map, name_hdr) {
            Error(msg) ->
              jsonrpc_error_response(
                400,
                Some(rpc_id),
                error_header_mismatch,
                msg,
                None,
              )

            Ok(Nil) ->
              case bpv == modern_protocol_version {
                False -> unsupported_version_response(Some(rpc_id), bpv)
                True ->
                  case validate_modern_meta(meta_opt) {
                    Error(msg) ->
                      jsonrpc_error_response(
                        400,
                        Some(rpc_id),
                        error_invalid_params,
                        msg,
                        None,
                      )

                    Ok(Nil) ->
                      case method {
                        "server/discover" ->
                          handle_discover(rpc_id, principal, oidc_ctx)

                        "tools/list" ->
                          handle_tools_list(
                            Modern20260728,
                            rpc_id,
                            params_map,
                            principal,
                            oidc_ctx,
                          )

                        "tools/call" ->
                          handle_tools_call(
                            Modern20260728,
                            rpc_id,
                            params_map,
                            principal,
                            oidc_ctx,
                            mcp_meta_url,
                            post_pubsub,
                          )

                        _ ->
                          bearer.enforce_rate_limit(
                            oidc_ctx.rate_limiter,
                            principal,
                            bearer.Read,
                            fn() {
                              jsonrpc_error_response(
                                404,
                                Some(rpc_id),
                                error_method_not_found,
                                "Method not found: " <> method,
                                None,
                              )
                            },
                          )
                      }
                  }
              }
          }
      }

    _, _ ->
      jsonrpc_error_response(
        400,
        Some(rpc_id),
        error_header_mismatch,
        "Header mismatch: MCP-Protocol-Version header and _meta protocolVersion are required and must match",
        None,
      )
  }
}

fn dispatch_legacy_request(
  rpc_id: RpcId,
  method: String,
  params_map: Dict(String, Dynamic),
  header_proto_opt: Option(String),
  name_hdr: SingleHeader,
  principal: Principal,
  oidc_ctx: Oidc,
  mcp_meta_url: String,
  post_pubsub: PubSub(timeline.PostEvent),
) -> wisp.Response {
  case validate_optional_legacy_name_header(method, params_map, name_hdr) {
    Error(msg) ->
      jsonrpc_error_response(
        400,
        Some(rpc_id),
        error_header_mismatch,
        msg,
        None,
      )

    Ok(Nil) ->
      case resolve_legacy_era(header_proto_opt) {
        Error(bad_ver) -> unsupported_version_response(Some(rpc_id), bad_ver)
        Ok(era) ->
          case method {
            "initialize" ->
              handle_legacy_initialize(rpc_id, params_map, principal, oidc_ctx)

            "ping" ->
              bearer.enforce_rate_limit(
                oidc_ctx.rate_limiter,
                principal,
                bearer.Read,
                fn() { jsonrpc_result_response(200, rpc_id, json.object([])) },
              )

            "tools/list" ->
              handle_tools_list(era, rpc_id, params_map, principal, oidc_ctx)

            "tools/call" ->
              handle_tools_call(
                era,
                rpc_id,
                params_map,
                principal,
                oidc_ctx,
                mcp_meta_url,
                post_pubsub,
              )

            _ ->
              bearer.enforce_rate_limit(
                oidc_ctx.rate_limiter,
                principal,
                bearer.Read,
                fn() {
                  jsonrpc_error_response(
                    200,
                    Some(rpc_id),
                    error_method_not_found,
                    "Method not found: " <> method,
                    None,
                  )
                },
              )
          }
      }
  }
}

fn handle_discover(
  rpc_id: RpcId,
  principal: Principal,
  oidc_ctx: Oidc,
) -> wisp.Response {
  use <- bearer.enforce_rate_limit(
    oidc_ctx.rate_limiter,
    principal,
    bearer.Read,
  )

  let result =
    json.object([
      #("resultType", json.string("complete")),
      #("supportedVersions", json.array(supported_versions, json.string)),
      #("capabilities", json.object([#("tools", json.object([]))])),
      #("instructions", json.string(server_instructions)),
      #("ttlMs", json.int(discover_ttl_ms)),
      #("cacheScope", json.string("private")),
      #("_meta", server_info_meta()),
    ])

  jsonrpc_result_response(200, rpc_id, result)
}

fn handle_legacy_initialize(
  rpc_id: RpcId,
  params_map: Dict(String, Dynamic),
  principal: Principal,
  oidc_ctx: Oidc,
) -> wisp.Response {
  use <- bearer.enforce_rate_limit(
    oidc_ctx.rate_limiter,
    principal,
    bearer.Read,
  )

  let validated = {
    use requested_ver <- result.try(parse_non_empty_string_field(
      params_map,
      "protocolVersion",
    ))
    use caps_opt <- result.try(parse_optional_object_field(
      params_map,
      "capabilities",
    ))
    use _caps <- result.try(option.to_result(caps_opt, Nil))
    use client_info_opt <- result.try(parse_optional_object_field(
      params_map,
      "clientInfo",
    ))
    use client_info <- result.try(option.to_result(client_info_opt, Nil))
    use _cname <- result.try(parse_string_field(client_info, "name"))
    use _cver <- result.try(parse_string_field(client_info, "version"))
    Ok(requested_ver)
  }

  case validated {
    Error(Nil) ->
      jsonrpc_error_response(
        200,
        Some(rpc_id),
        error_invalid_params,
        "Invalid params: initialize requires protocolVersion, capabilities, and clientInfo",
        None,
      )

    Ok(requested_ver) -> {
      let negotiated = case requested_ver {
        "2025-11-25" | "2025-06-18" | "2025-03-26" -> requested_ver
        _ -> legacy_2025_11_25
      }

      let result =
        json.object([
          #("protocolVersion", json.string(negotiated)),
          #("capabilities", json.object([#("tools", json.object([]))])),
          #(
            "serverInfo",
            json.object([
              #("name", json.string(server_name)),
              #("version", json.string(server_version)),
            ]),
          ),
          #("instructions", json.string(server_instructions)),
        ])

      jsonrpc_result_response(200, rpc_id, result)
    }
  }
}

fn handle_tools_list(
  era: ProtocolEra,
  rpc_id: RpcId,
  params_map: Dict(String, Dynamic),
  principal: Principal,
  oidc_ctx: Oidc,
) -> wisp.Response {
  use <- bearer.enforce_rate_limit(
    oidc_ctx.rate_limiter,
    principal,
    bearer.Read,
  )

  case validate_optional_empty_cursor(params_map) {
    Error(Nil) ->
      jsonrpc_error_response(
        status_for_invalid_params(era),
        Some(rpc_id),
        error_invalid_params,
        "Invalid params: unknown pagination cursor",
        None,
      )

    Ok(Nil) -> {
      let tools_json = json.array(tool_definitions(era), fn(item) { item })
      let result = case era {
        Modern20260728 ->
          json.object([
            #("resultType", json.string("complete")),
            #("tools", tools_json),
            #("ttlMs", json.int(tools_list_ttl_ms)),
            #("cacheScope", json.string("private")),
            #("_meta", server_info_meta()),
          ])

        Legacy20251125 | Legacy20250618 | Legacy20250326 ->
          json.object([#("tools", tools_json)])
      }

      jsonrpc_result_response(200, rpc_id, result)
    }
  }
}

fn handle_tools_call(
  era: ProtocolEra,
  rpc_id: RpcId,
  params_map: Dict(String, Dynamic),
  principal: Principal,
  oidc_ctx: Oidc,
  mcp_meta_url: String,
  post_pubsub: PubSub(timeline.PostEvent),
) -> wisp.Response {
  case parse_non_empty_string_field(params_map, "name") {
    Error(Nil) ->
      bearer.enforce_rate_limit(
        oidc_ctx.rate_limiter,
        principal,
        bearer.Read,
        fn() {
          jsonrpc_error_response(
            status_for_invalid_params(era),
            Some(rpc_id),
            error_invalid_params,
            "Invalid params: tools/call requires a non-empty tool name",
            None,
          )
        },
      )

    Ok(tool_name) ->
      case parse_optional_object_field(params_map, "arguments") {
        Error(Nil) ->
          bearer.enforce_rate_limit(
            oidc_ctx.rate_limiter,
            principal,
            bearer.Read,
            fn() {
              jsonrpc_error_response(
                status_for_invalid_params(era),
                Some(rpc_id),
                error_invalid_params,
                "Invalid params: arguments must be a JSON object",
                None,
              )
            },
          )

        Ok(args_opt) -> {
          let args = option.unwrap(args_opt, dict.new())
          case tool_name {
            "list_posts" -> {
              use <- bearer.require_scope_for_resource(
                principal,
                scope.PostsRead,
                mcp_meta_url,
              )
              use <- bearer.enforce_rate_limit(
                oidc_ctx.rate_limiter,
                principal,
                bearer.Read,
              )
              execute_list_posts(era, rpc_id, args, oidc_ctx)
            }

            "get_post" -> {
              use <- bearer.require_scope_for_resource(
                principal,
                scope.PostsRead,
                mcp_meta_url,
              )
              use <- bearer.enforce_rate_limit(
                oidc_ctx.rate_limiter,
                principal,
                bearer.Read,
              )
              execute_get_post(era, rpc_id, args, oidc_ctx)
            }

            "create_post" -> {
              use <- bearer.require_scope_for_resource(
                principal,
                scope.PostsWrite,
                mcp_meta_url,
              )
              use <- bearer.enforce_rate_limit(
                oidc_ctx.rate_limiter,
                principal,
                bearer.PostCreate,
              )
              execute_create_post(
                era,
                rpc_id,
                args,
                principal,
                oidc_ctx,
                post_pubsub,
              )
            }

            "delete_post" -> {
              use <- bearer.require_scope_for_resource(
                principal,
                scope.PostsDelete,
                mcp_meta_url,
              )
              use <- bearer.enforce_rate_limit(
                oidc_ctx.rate_limiter,
                principal,
                bearer.Write,
              )
              execute_delete_post(
                era,
                rpc_id,
                args,
                principal,
                oidc_ctx,
                post_pubsub,
              )
            }

            "get_me" -> {
              case
                oidc.has_scope(principal, scope.OpenId)
                || oidc.has_scope(principal, scope.Profile)
                || oidc.has_scope(principal, scope.PostsRead)
                || oidc.has_scope(principal, scope.PostsWrite)
                || oidc.has_scope(principal, scope.PostsDelete)
              {
                False ->
                  bearer.require_scope_for_resource(
                    principal,
                    scope.PostsRead,
                    mcp_meta_url,
                    fn() { wisp.internal_server_error() },
                  )
                True -> {
                  use <- bearer.enforce_rate_limit(
                    oidc_ctx.rate_limiter,
                    principal,
                    bearer.Read,
                  )
                  execute_get_me(era, rpc_id, args, principal)
                }
              }
            }

            _ ->
              bearer.enforce_rate_limit(
                oidc_ctx.rate_limiter,
                principal,
                bearer.Read,
                fn() {
                  jsonrpc_error_response(
                    200,
                    Some(rpc_id),
                    error_invalid_params,
                    "Unknown tool: " <> tool_name,
                    None,
                  )
                },
              )
          }
        }
      }
  }
}

fn execute_get_me(
  era: ProtocolEra,
  rpc_id: RpcId,
  args: Dict(String, Dynamic),
  principal: Principal,
) -> wisp.Response {
  case ensure_only_allowed_keys(args, []) {
    Error(err_msg) -> tool_error_response(era, rpc_id, err_msg)
    Ok(Nil) -> {
      let name = case
        oidc.has_scope(principal, scope.Profile)
        || oidc.has_scope(principal, scope.PostsRead)
        || oidc.has_scope(principal, scope.PostsWrite)
        || oidc.has_scope(principal, scope.PostsDelete)
      {
        True -> Some(principal.user.name)
        False -> None
      }

      let structured =
        json.object([
          #(
            "user",
            json.object([
              #("sub", json.string(principal.sub)),
              #("name", json.nullable(name, json.string)),
            ]),
          ),
          #("client_id", json.string(principal.client_id)),
          #(
            "scopes",
            json.array(scope.to_sorted_strings(principal.scopes), json.string),
          ),
        ])

      tool_success_response(era, rpc_id, structured)
    }
  }
}

fn execute_list_posts(
  era: ProtocolEra,
  rpc_id: RpcId,
  args: Dict(String, Dynamic),
  oidc_ctx: Oidc,
) -> wisp.Response {
  let parsed = {
    use _ <- result.try(
      ensure_only_allowed_keys(args, ["limit", "before", "after"]),
    )
    use limit <- result.try(parse_limit_arg(args))
    use before <- result.try(parse_optional_uuid_arg(args, "before"))
    use after <- result.try(parse_optional_uuid_arg(args, "after"))
    case before, after {
      Some(_), Some(_) ->
        Error("Cannot specify both before and after cursors simultaneously")
      _, _ -> Ok(#(limit, before, after))
    }
  }

  case parsed {
    Error(err_msg) -> tool_error_response(era, rpc_id, err_msg)
    Ok(#(limit, before, after)) -> {
      let query_res = case before, after {
        Some(before_id), None ->
          post_repo.list_before(oidc_ctx.db, before_id, limit)
        None, Some(after_id) ->
          post_repo.list_after(oidc_ctx.db, after_id, limit)
        None, None -> post_repo.list_recent(oidc_ctx.db, limit)
        Some(_), Some(_) -> Ok([])
      }

      case query_res {
        Ok(rows) -> {
          let structured =
            json.object([#("posts", json.array(rows, encode_post_row))])
          tool_success_response(era, rpc_id, structured)
        }
        Error(_) ->
          jsonrpc_error_response(
            500,
            Some(rpc_id),
            error_internal,
            "Internal error",
            None,
          )
      }
    }
  }
}

fn execute_get_post(
  era: ProtocolEra,
  rpc_id: RpcId,
  args: Dict(String, Dynamic),
  oidc_ctx: Oidc,
) -> wisp.Response {
  let parsed = {
    use _ <- result.try(ensure_only_allowed_keys(args, ["id"]))
    parse_required_uuid_arg(args, "id")
  }

  case parsed {
    Error(err_msg) -> tool_error_response(era, rpc_id, err_msg)
    Ok(post_id) ->
      case post_repo.find_by_id(oidc_ctx.db, post_id) {
        Ok(Some(row)) ->
          tool_success_response(
            era,
            rpc_id,
            json.object([#("post", encode_post_row(row))]),
          )
        Ok(None) -> tool_error_response(era, rpc_id, "Post not found")
        Error(_) ->
          jsonrpc_error_response(
            500,
            Some(rpc_id),
            error_internal,
            "Internal error",
            None,
          )
      }
  }
}

fn execute_create_post(
  era: ProtocolEra,
  rpc_id: RpcId,
  args: Dict(String, Dynamic),
  principal: Principal,
  oidc_ctx: Oidc,
  post_pubsub: PubSub(timeline.PostEvent),
) -> wisp.Response {
  let parsed = {
    use _ <- result.try(ensure_only_allowed_keys(args, ["body"]))
    case parse_string_field(args, "body") {
      Ok(raw_body) -> Ok(raw_body)
      Error(Nil) -> Error("Missing or invalid argument 'body': expected string")
    }
  }

  case parsed {
    Error(err_msg) -> tool_error_response(era, rpc_id, err_msg)
    Ok(raw_body) -> {
      let via = Some(oidc.post_via(principal, oidc.McpChannel))
      case
        post_repo.create_with_attribution(
          oidc_ctx.db,
          principal.user.id,
          raw_body,
          via,
          Some(principal.client_id),
        )
      {
        Ok(created) -> {
          pubsub.publish(
            post_pubsub,
            timeline.Created(timeline.Post(
              id: created.id,
              user_id: principal.user.id,
              author_name: principal.user.name,
              body: created.body,
              created_at: created.created_at,
              via: created.via,
              via_client_id: created.via_client_id,
            )),
          )

          let structured =
            json.object([
              #(
                "post",
                encode_post_fields(
                  created.id,
                  principal.user.name,
                  created.body,
                  created.created_at,
                  created.via,
                ),
              ),
            ])
          tool_success_response(era, rpc_id, structured)
        }

        Error(post_repo.InvalidBody(post_repo.EmptyBody)) ->
          tool_error_response(era, rpc_id, "Post body must not be empty")

        Error(post_repo.InvalidBody(post_repo.BodyTooLong(length:, max:))) ->
          tool_error_response(
            era,
            rpc_id,
            "Post body exceeds maximum length of "
              <> int.to_string(max)
              <> " characters (got "
              <> int.to_string(length)
              <> ")",
          )

        Error(post_repo.InvalidBody(post_repo.BodyTooLarge(..))) ->
          tool_error_response(
            era,
            rpc_id,
            "Post body exceeds maximum allowed byte size",
          )

        Error(post_repo.QueryError(_)) ->
          jsonrpc_error_response(
            500,
            Some(rpc_id),
            error_internal,
            "Internal error",
            None,
          )
      }
    }
  }
}

fn execute_delete_post(
  era: ProtocolEra,
  rpc_id: RpcId,
  args: Dict(String, Dynamic),
  principal: Principal,
  oidc_ctx: Oidc,
  post_pubsub: PubSub(timeline.PostEvent),
) -> wisp.Response {
  let parsed = {
    use _ <- result.try(ensure_only_allowed_keys(args, ["id"]))
    parse_required_uuid_arg(args, "id")
  }

  case parsed {
    Error(err_msg) -> tool_error_response(era, rpc_id, err_msg)
    Ok(normalized_id) ->
      case post_repo.delete(oidc_ctx.db, normalized_id, principal.user.id) {
        Ok(True) -> {
          pubsub.publish(post_pubsub, timeline.Deleted(normalized_id))
          let structured =
            json.object([
              #("deleted", json.bool(True)),
              #("id", json.string(normalized_id)),
            ])
          tool_success_response(era, rpc_id, structured)
        }
        Ok(False) -> tool_error_response(era, rpc_id, "Post not found")
        Error(_) ->
          jsonrpc_error_response(
            500,
            Some(rpc_id),
            error_internal,
            "Internal error",
            None,
          )
      }
  }
}

// ---------------------------------------------------------------------------
// Tool Definitions & Results
// ---------------------------------------------------------------------------

fn tool_definitions(era: ProtocolEra) -> List(json.Json) {
  let via_schema =
    json.object([
      #(
        "anyOf",
        json.array(
          [
            json.object([#("type", json.string("null"))]),
            json.object([
              #("type", json.string("object")),
              #(
                "properties",
                json.object([
                  #(
                    "kind",
                    json.object([
                      #("type", json.string("string")),
                      #("enum", json.array(["bot", "app", "mcp"], json.string)),
                    ]),
                  ),
                  #(
                    "label",
                    json.object([
                      #(
                        "anyOf",
                        json.array(
                          [
                            json.object([#("type", json.string("string"))]),
                            json.object([#("type", json.string("null"))]),
                          ],
                          fn(x) { x },
                        ),
                      ),
                    ]),
                  ),
                ]),
              ),
              #("required", json.array(["kind", "label"], json.string)),
            ]),
          ],
          fn(x) { x },
        ),
      ),
    ])

  let post_schema =
    json.object([
      #("type", json.string("object")),
      #(
        "properties",
        json.object([
          #("id", json.object([#("type", json.string("string"))])),
          #("author_name", json.object([#("type", json.string("string"))])),
          #("body", json.object([#("type", json.string("string"))])),
          #("created_at", json.object([#("type", json.string("string"))])),
          #("via", via_schema),
        ]),
      ),
      #(
        "required",
        json.array(
          ["id", "author_name", "body", "created_at", "via"],
          json.string,
        ),
      ),
    ])

  let single_post_output =
    json.object([
      #("type", json.string("object")),
      #("properties", json.object([#("post", post_schema)])),
      #("required", json.array(["post"], json.string)),
    ])

  [
    build_tool_def(
      era,
      "list_posts",
      "List Posts",
      "List recent posts from the lote timeline in reverse chronological order (newest first). Supports cursor pagination via before or after post UUID.",
      json.object([
        #("type", json.string("object")),
        #(
          "properties",
          json.object([
            #(
              "limit",
              json.object([
                #("type", json.string("integer")),
                #("minimum", json.int(1)),
                #("maximum", json.int(max_limit)),
                #("default", json.int(default_limit)),
                #(
                  "description",
                  json.string(
                    "Maximum number of posts to return (1..50, default 20).",
                  ),
                ),
              ]),
            ),
            #(
              "before",
              json.object([
                #("type", json.string("string")),
                #(
                  "description",
                  json.string(
                    "Return posts older than this post UUID (mutually exclusive with after).",
                  ),
                ),
              ]),
            ),
            #(
              "after",
              json.object([
                #("type", json.string("string")),
                #(
                  "description",
                  json.string(
                    "Return posts newer than this post UUID (mutually exclusive with before).",
                  ),
                ),
              ]),
            ),
          ]),
        ),
        #("additionalProperties", json.bool(False)),
      ]),
      json.object([
        #("type", json.string("object")),
        #(
          "properties",
          json.object([
            #(
              "posts",
              json.object([
                #("type", json.string("array")),
                #("items", post_schema),
              ]),
            ),
          ]),
        ),
        #("required", json.array(["posts"], json.string)),
      ]),
      tool_annotations(True, False, True),
    ),
    build_tool_def(
      era,
      "get_post",
      "Get Post",
      "Retrieve a single post by its UUID.",
      json.object([
        #("type", json.string("object")),
        #(
          "properties",
          json.object([
            #(
              "id",
              json.object([
                #("type", json.string("string")),
                #("description", json.string("UUID of the post to retrieve.")),
              ]),
            ),
          ]),
        ),
        #("required", json.array(["id"], json.string)),
        #("additionalProperties", json.bool(False)),
      ]),
      single_post_output,
      tool_annotations(True, False, True),
    ),
    build_tool_def(
      era,
      "create_post",
      "Create Post",
      "Publish a new micropost (1..300 characters) on behalf of the authenticated personal account.",
      json.object([
        #("type", json.string("object")),
        #(
          "properties",
          json.object([
            #(
              "body",
              json.object([
                #("type", json.string("string")),
                #("minLength", json.int(1)),
                #("maxLength", json.int(post_repo.max_body_length)),
                #(
                  "description",
                  json.string(
                    "Post text content (1..300 characters after trimming whitespace).",
                  ),
                ),
              ]),
            ),
          ]),
        ),
        #("required", json.array(["body"], json.string)),
        #("additionalProperties", json.bool(False)),
      ]),
      single_post_output,
      tool_annotations(False, False, False),
    ),
    build_tool_def(
      era,
      "delete_post",
      "Delete Post",
      "Delete a post owned by the authenticated personal account by its UUID.",
      json.object([
        #("type", json.string("object")),
        #(
          "properties",
          json.object([
            #(
              "id",
              json.object([
                #("type", json.string("string")),
                #("description", json.string("UUID of the post to delete.")),
              ]),
            ),
          ]),
        ),
        #("required", json.array(["id"], json.string)),
        #("additionalProperties", json.bool(False)),
      ]),
      json.object([
        #("type", json.string("object")),
        #(
          "properties",
          json.object([
            #("deleted", json.object([#("type", json.string("boolean"))])),
            #("id", json.object([#("type", json.string("string"))])),
          ]),
        ),
        #("required", json.array(["deleted", "id"], json.string)),
      ]),
      tool_annotations(False, True, True),
    ),
    build_tool_def(
      era,
      "get_me",
      "Get Current Account",
      "Return the authenticated personal account identity (sub and display name), client_id, and granted token scopes without requiring OpenID Connect scopes.",
      json.object([
        #("type", json.string("object")),
        #("properties", json.object([])),
        #("additionalProperties", json.bool(False)),
      ]),
      json.object([
        #("type", json.string("object")),
        #(
          "properties",
          json.object([
            #(
              "user",
              json.object([
                #("type", json.string("object")),
                #(
                  "properties",
                  json.object([
                    #("sub", json.object([#("type", json.string("string"))])),
                    #(
                      "name",
                      json.object([
                        #(
                          "anyOf",
                          json.array(
                            [
                              json.object([#("type", json.string("string"))]),
                              json.object([#("type", json.string("null"))]),
                            ],
                            fn(x) { x },
                          ),
                        ),
                      ]),
                    ),
                  ]),
                ),
                #("required", json.array(["sub", "name"], json.string)),
              ]),
            ),
            #("client_id", json.object([#("type", json.string("string"))])),
            #(
              "scopes",
              json.object([
                #("type", json.string("array")),
                #("items", json.object([#("type", json.string("string"))])),
              ]),
            ),
          ]),
        ),
        #("required", json.array(["user", "client_id", "scopes"], json.string)),
      ]),
      tool_annotations(True, False, True),
    ),
  ]
}

fn build_tool_def(
  era: ProtocolEra,
  name: String,
  title: String,
  description: String,
  input_schema: json.Json,
  output_schema: json.Json,
  annotations: json.Json,
) -> json.Json {
  case era {
    Legacy20250326 ->
      json.object([
        #("name", json.string(name)),
        #("description", json.string(description)),
        #("inputSchema", input_schema),
        #("annotations", annotations),
      ])

    Modern20260728 | Legacy20251125 | Legacy20250618 ->
      json.object([
        #("name", json.string(name)),
        #("title", json.string(title)),
        #("description", json.string(description)),
        #("inputSchema", input_schema),
        #("outputSchema", output_schema),
        #("annotations", annotations),
      ])
  }
}

fn tool_annotations(
  read_only: Bool,
  destructive: Bool,
  idempotent: Bool,
) -> json.Json {
  json.object([
    #("readOnlyHint", json.bool(read_only)),
    #("destructiveHint", json.bool(destructive)),
    #("idempotentHint", json.bool(idempotent)),
    #("openWorldHint", json.bool(False)),
  ])
}

fn tool_success_response(
  era: ProtocolEra,
  rpc_id: RpcId,
  structured: json.Json,
) -> wisp.Response {
  let text = json.to_string(structured)
  let content =
    json.array(
      [
        json.object([
          #("type", json.string("text")),
          #("text", json.string(text)),
        ]),
      ],
      fn(item) { item },
    )

  let result = case era {
    Modern20260728 ->
      json.object([
        #("resultType", json.string("complete")),
        #("content", content),
        #("structuredContent", structured),
        #("isError", json.bool(False)),
        #("_meta", server_info_meta()),
      ])

    Legacy20251125 | Legacy20250618 ->
      json.object([
        #("content", content),
        #("structuredContent", structured),
        #("isError", json.bool(False)),
      ])

    Legacy20250326 ->
      json.object([
        #("content", content),
        #("isError", json.bool(False)),
      ])
  }

  jsonrpc_result_response(200, rpc_id, result)
}

fn tool_error_response(
  era: ProtocolEra,
  rpc_id: RpcId,
  message: String,
) -> wisp.Response {
  let content =
    json.array(
      [
        json.object([
          #("type", json.string("text")),
          #("text", json.string(message)),
        ]),
      ],
      fn(item) { item },
    )

  let result = case era {
    Modern20260728 ->
      json.object([
        #("resultType", json.string("complete")),
        #("content", content),
        #("isError", json.bool(True)),
        #("_meta", server_info_meta()),
      ])

    Legacy20251125 | Legacy20250618 | Legacy20250326 ->
      json.object([
        #("content", content),
        #("isError", json.bool(True)),
      ])
  }

  jsonrpc_result_response(200, rpc_id, result)
}

fn encode_post_row(row: PostRow) -> json.Json {
  encode_post_fields(row.id, row.author_name, row.body, row.created_at, row.via)
}

fn encode_post_fields(
  id: String,
  author_name: String,
  body: String,
  created_at: Timestamp,
  via: Option(post_repo.PostVia),
) -> json.Json {
  json.object([
    #("id", json.string(id)),
    #("author_name", json.string(author_name)),
    #("body", json.string(body)),
    #(
      "created_at",
      json.string(timestamp.to_rfc3339(created_at, calendar.utc_offset)),
    ),
    #("via", post_repo.encode_via(via)),
  ])
}

// ---------------------------------------------------------------------------
// Argument & Header Validation Helpers
// ---------------------------------------------------------------------------

fn ensure_only_allowed_keys(
  args: Dict(String, Dynamic),
  allowed: List(String),
) -> Result(Nil, String) {
  let unexpected =
    args
    |> dict.keys
    |> list.filter(fn(k) { !list.contains(allowed, k) })

  case unexpected {
    [] -> Ok(Nil)
    [first, ..] -> Error("Unexpected argument '" <> first <> "'")
  }
}

fn parse_limit_arg(args: Dict(String, Dynamic)) -> Result(Int, String) {
  case dict.get(args, "limit") {
    Error(Nil) -> Ok(default_limit)
    Ok(dyn) ->
      case decode.run(dyn, decode.int) {
        Ok(n) if n >= 1 && n <= max_limit -> Ok(n)
        _ -> Error("Invalid 'limit': expected an integer between 1 and 50")
      }
  }
}

fn parse_optional_uuid_arg(
  args: Dict(String, Dynamic),
  key: String,
) -> Result(Option(String), String) {
  case dict.get(args, key) {
    Error(Nil) -> Ok(None)
    Ok(dyn) ->
      case decode.run(dyn, decode.string) {
        Error(_) -> Error("Invalid '" <> key <> "': expected a UUID string")
        Ok(raw) ->
          case uuid.normalize(raw) {
            Ok(normalized) -> Ok(Some(normalized))
            Error(_) -> Error("Invalid '" <> key <> "': expected a valid UUID")
          }
      }
  }
}

fn parse_required_uuid_arg(
  args: Dict(String, Dynamic),
  key: String,
) -> Result(String, String) {
  case dict.get(args, key) {
    Error(Nil) -> Error("Missing required argument '" <> key <> "'")
    Ok(dyn) ->
      case decode.run(dyn, decode.string) {
        Error(_) -> Error("Invalid '" <> key <> "': expected a UUID string")
        Ok(raw) ->
          case uuid.normalize(raw) {
            Ok(normalized) -> Ok(normalized)
            Error(_) -> Error("Invalid '" <> key <> "': expected a valid UUID")
          }
      }
  }
}

fn validate_optional_empty_cursor(
  params_map: Dict(String, Dynamic),
) -> Result(Nil, Nil) {
  case dict.get(params_map, "cursor") {
    Error(Nil) -> Ok(Nil)
    Ok(dyn) ->
      case decode.run(dyn, decode.string) {
        Ok("") -> Ok(Nil)
        _ -> Error(Nil)
      }
  }
}

fn validate_modern_meta(
  meta_opt: Option(Dict(String, Dynamic)),
) -> Result(Nil, String) {
  case meta_opt {
    None -> Error("Invalid params: _meta object is required")
    Some(meta_map) ->
      case parse_optional_object_field(meta_map, meta_client_capabilities_key) {
        Ok(Some(_)) ->
          case parse_optional_object_field(meta_map, meta_client_info_key) {
            Error(Nil) ->
              Error(
                "Invalid params: _meta['"
                <> meta_client_info_key
                <> "'] must be an object",
              )
            Ok(None) -> Ok(Nil)
            Ok(Some(info)) ->
              case
                parse_string_field(info, "name"),
                parse_string_field(info, "version")
              {
                Ok(_), Ok(_) -> Ok(Nil)
                _, _ ->
                  Error(
                    "Invalid params: clientInfo requires string name and version",
                  )
              }
          }

        _ ->
          Error(
            "Invalid params: _meta['"
            <> meta_client_capabilities_key
            <> "'] object is required",
          )
      }
  }
}

fn validate_modern_mcp_name_header(
  method: String,
  params_map: Dict(String, Dynamic),
  name_hdr: SingleHeader,
) -> Result(Nil, String) {
  case method {
    "tools/call" | "prompts/get" ->
      require_matching_name_header(params_map, "name", name_hdr)

    "resources/read" ->
      require_matching_name_header(params_map, "uri", name_hdr)

    _ ->
      case name_hdr {
        HeaderMissing -> Ok(Nil)
        HeaderSingle(raw) ->
          case decode_mcp_encoded_header(raw) {
            Ok(_) -> Ok(Nil)
            Error(Nil) -> Error("Header mismatch: malformed Mcp-Name header")
          }
        HeaderDuplicate -> Error("Header mismatch: duplicate Mcp-Name header")
      }
  }
}

fn validate_optional_legacy_name_header(
  method: String,
  params_map: Dict(String, Dynamic),
  name_hdr: SingleHeader,
) -> Result(Nil, String) {
  case name_hdr {
    HeaderMissing -> Ok(Nil)
    HeaderDuplicate -> Error("Header mismatch: duplicate Mcp-Name header")
    HeaderSingle(_) ->
      validate_modern_mcp_name_header(method, params_map, name_hdr)
  }
}

fn require_matching_name_header(
  params_map: Dict(String, Dynamic),
  source_field: String,
  name_hdr: SingleHeader,
) -> Result(Nil, String) {
  case name_hdr {
    HeaderMissing | HeaderDuplicate ->
      Error(
        "Header mismatch: Mcp-Name header is required for this method and must match params."
        <> source_field,
      )

    HeaderSingle(raw_hdr) ->
      case decode_mcp_encoded_header(raw_hdr) {
        Error(Nil) -> Error("Header mismatch: malformed Mcp-Name header")
        Ok(decoded_hdr) ->
          case parse_string_field(params_map, source_field) {
            Ok(body_val) if body_val == decoded_hdr -> Ok(Nil)
            _ ->
              Error(
                "Header mismatch: Mcp-Name header does not match params."
                <> source_field,
              )
          }
      }
  }
}

/// Decodes an MCP `Mcp-Name` / `Mcp-Param-*` HTTP header value per the
/// `2026-07-28` Streamable HTTP Value Encoding specification, handling both
/// plain visible-ASCII values and `=?base64?...?=` sentinel-encoded UTF-8.
pub fn decode_mcp_encoded_header(raw: String) -> Result(String, Nil) {
  case is_valid_header_field_chars(raw) {
    False -> Error(Nil)
    True ->
      case string.starts_with(raw, "=?base64?") && string.ends_with(raw, "?=") {
        False -> Ok(raw)
        True -> {
          let total_len = bit_array.byte_size(<<raw:utf8>>)
          case total_len >= 11 {
            False -> Error(Nil)
            True -> {
              let b64 = string.slice(raw, at_index: 9, length: total_len - 11)
              case is_strict_standard_base64(b64) {
                False -> Error(Nil)
                True -> {
                  use decoded_bits <- result.try(bit_array.base64_decode(b64))
                  bit_array.to_string(decoded_bits)
                }
              }
            }
          }
        }
      }
  }
}

fn is_valid_header_field_chars(raw: String) -> Bool {
  let bytes = <<raw:utf8>>
  case bit_array.byte_size(bytes) > 0 && string.trim(raw) == raw {
    False -> False
    True -> check_visible_ascii_or_space_bytes(bytes)
  }
}

fn check_visible_ascii_or_space_bytes(bits: BitArray) -> Bool {
  case bits {
    <<>> -> True
    <<b:8, rest:bits>> ->
      case b == 0x09 || b == 0x20 || { b >= 0x21 && b <= 0x7E } {
        True -> check_visible_ascii_or_space_bytes(rest)
        False -> False
      }
    _ -> False
  }
}

fn is_valid_plain_header_token(raw: String) -> Bool {
  let bytes = <<raw:utf8>>
  bit_array.byte_size(bytes) > 0 && check_visible_no_space_bytes(bytes)
}

fn check_visible_no_space_bytes(bits: BitArray) -> Bool {
  case bits {
    <<>> -> True
    <<b:8, rest:bits>> ->
      case b >= 0x21 && b <= 0x7E {
        True -> check_visible_no_space_bytes(rest)
        False -> False
      }
    _ -> False
  }
}

fn is_strict_standard_base64(b64: String) -> Bool {
  let bytes = <<b64:utf8>>
  let size = bit_array.byte_size(bytes)
  case size % 4 == 0 {
    False -> False
    True -> check_base64_bytes(bytes, 0)
  }
}

fn check_base64_bytes(bits: BitArray, pad_count: Int) -> Bool {
  case bits {
    <<>> -> pad_count <= 2
    <<0x3D:8, rest:bits>> ->
      case pad_count < 2 {
        True -> check_base64_bytes(rest, pad_count + 1)
        False -> False
      }
    <<b:8, rest:bits>> ->
      case pad_count > 0 {
        True -> False
        False ->
          case
            { b >= 0x41 && b <= 0x5A }
            || { b >= 0x61 && b <= 0x7A }
            || { b >= 0x30 && b <= 0x39 }
            || b == 0x2B
            || b == 0x2F
          {
            True -> check_base64_bytes(rest, 0)
            False -> False
          }
      }
    _ -> False
  }
}

fn resolve_legacy_era(
  header_proto_opt: Option(String),
) -> Result(ProtocolEra, String) {
  case header_proto_opt {
    None | Some("2025-03-26") -> Ok(Legacy20250326)
    Some("2025-11-25") -> Ok(Legacy20251125)
    Some("2025-06-18") -> Ok(Legacy20250618)
    Some(other) -> Error(other)
  }
}

fn status_for_invalid_params(era: ProtocolEra) -> Int {
  case era {
    Modern20260728 -> 400
    Legacy20251125 | Legacy20250618 | Legacy20250326 -> 200
  }
}

// ---------------------------------------------------------------------------
// Transport Envelope Helpers
// ---------------------------------------------------------------------------

fn lookup_single_header(
  req: wisp.Request,
  target_lower: String,
) -> SingleHeader {
  let matches =
    list.filter_map(req.headers, fn(h) {
      case string.lowercase(h.0) == target_lower {
        True -> Ok(h.1)
        False -> Error(Nil)
      }
    })

  case matches {
    [] -> HeaderMissing
    [single] -> HeaderSingle(single)
    [_, _, ..] -> HeaderDuplicate
  }
}

fn validate_if_present_plain_header(
  hdr: SingleHeader,
) -> Result(Option(String), Nil) {
  case hdr {
    HeaderMissing -> Ok(None)
    HeaderSingle(raw) ->
      case is_valid_plain_header_token(raw) {
        True -> Ok(Some(raw))
        False -> Error(Nil)
      }
    HeaderDuplicate -> Error(Nil)
  }
}

fn validate_if_present_method_header(
  hdr: SingleHeader,
  expected_method: String,
) -> Result(Bool, Nil) {
  case hdr {
    HeaderMissing -> Ok(False)
    HeaderSingle(raw) ->
      case is_valid_plain_header_token(raw) && raw == expected_method {
        True -> Ok(True)
        False -> Error(Nil)
      }
    HeaderDuplicate -> Error(Nil)
  }
}

fn require_acceptable_response_media(
  req: wisp.Request,
  next: fn() -> wisp.Response,
) -> wisp.Response {
  let accept_headers =
    list.filter_map(req.headers, fn(h) {
      case string.lowercase(h.0) == "accept" {
        True -> Ok(h.1)
        False -> Error(Nil)
      }
    })

  case accept_headers {
    [] -> next()
    headers -> {
      let combined = string.join(headers, ",")
      case string.trim(combined) == "" || accept_allows_json(combined) {
        True -> next()
        False ->
          jsonrpc_error_response(
            406,
            None,
            error_invalid_request,
            "Not Acceptable: Accept header must allow application/json",
            None,
          )
      }
    }
  }
}

fn accept_allows_json(combined: String) -> Bool {
  combined
  |> string.split(",")
  |> list.any(fn(entry) {
    let parts = string.split(entry, ";") |> list.map(string.trim)
    case parts {
      [] -> False
      [media_range, ..params] -> {
        let lower_media = string.lowercase(media_range)
        let allowed_type =
          lower_media == "application/json"
          || lower_media == "application/*"
          || lower_media == "*/*"
        allowed_type && !has_zero_qvalue(params)
      }
    }
  })
}

fn has_zero_qvalue(params: List(String)) -> Bool {
  list.any(params, fn(param) {
    case string.split_once(param, "=") {
      Ok(#(k, v)) ->
        case string.lowercase(string.trim(k)) == "q" {
          False -> False
          True -> {
            let trimmed_v = string.trim(v)
            case int.parse(trimmed_v), float.parse(trimmed_v) {
              Ok(0), _ -> True
              _, Ok(q) if q <=. 0.0 -> True
              _, _ -> False
            }
          }
        }
      Error(_) -> False
    }
  })
}

fn require_json_content_type(
  req: wisp.Request,
  next: fn() -> wisp.Response,
) -> wisp.Response {
  case lookup_single_header(req, "content-type") {
    HeaderSingle(raw) -> {
      let base = case string.split_once(raw, ";") {
        Ok(#(media, _)) -> media
        Error(_) -> raw
      }
      case string.lowercase(string.trim(base)) == "application/json" {
        True -> next()
        False ->
          jsonrpc_error_response(
            400,
            None,
            error_invalid_request,
            "Invalid Request: Content-Type must be application/json",
            None,
          )
      }
    }
    _ ->
      jsonrpc_error_response(
        400,
        None,
        error_invalid_request,
        "Invalid Request: Content-Type must be application/json",
        None,
      )
  }
}

fn read_utf8_body(
  req: wisp.Request,
  next: fn(String) -> wisp.Response,
) -> wisp.Response {
  let req = wisp.set_max_body_size(req, max_mcp_payload_bytes)
  case wisp.read_body_bits(req) {
    Error(_) ->
      jsonrpc_error_response(
        413,
        None,
        error_invalid_request,
        "Payload too large",
        None,
      )

    Ok(bits) ->
      case bit_array.byte_size(bits) > max_mcp_payload_bytes {
        True ->
          jsonrpc_error_response(
            413,
            None,
            error_invalid_request,
            "Payload too large",
            None,
          )

        False ->
          case bit_array.to_string(bits) {
            Error(_) ->
              jsonrpc_error_response(
                400,
                None,
                error_parse,
                "Parse error: invalid UTF-8",
                None,
              )
            Ok(text) -> next(text)
          }
      }
  }
}

// ---------------------------------------------------------------------------
// JSON-RPC Envelope Decoding & Encoding
// ---------------------------------------------------------------------------

fn parse_optional_id_field(
  top: Dict(String, Dynamic),
) -> Result(Option(RpcId), Nil) {
  case dict.get(top, "id") {
    Error(Nil) -> Ok(None)
    Ok(id_dyn) -> {
      let id_decoder =
        decode.one_of(decode.string |> decode.map(StringId), [
          decode.int |> decode.map(IntId),
        ])
      case decode.run(id_dyn, id_decoder) {
        Ok(rpc_id) -> Ok(Some(rpc_id))
        Error(_) -> Error(Nil)
      }
    }
  }
}

fn parse_string_field(
  map: Dict(String, Dynamic),
  key: String,
) -> Result(String, Nil) {
  case dict.get(map, key) {
    Error(Nil) -> Error(Nil)
    Ok(dyn) -> decode.run(dyn, decode.string) |> result.replace_error(Nil)
  }
}

fn parse_non_empty_string_field(
  map: Dict(String, Dynamic),
  key: String,
) -> Result(String, Nil) {
  use s <- result.try(parse_string_field(map, key))
  case s != "" {
    True -> Ok(s)
    False -> Error(Nil)
  }
}

fn parse_optional_object_field(
  map: Dict(String, Dynamic),
  key: String,
) -> Result(Option(Dict(String, Dynamic)), Nil) {
  case dict.get(map, key) {
    Error(Nil) -> Ok(None)
    Ok(dyn) ->
      decode.run(dyn, decode.dict(decode.string, decode.dynamic))
      |> result.map(Some)
      |> result.replace_error(Nil)
  }
}

fn extract_meta_protocol_version(
  meta_opt: Option(Dict(String, Dynamic)),
) -> Result(Option(String), Nil) {
  case meta_opt {
    None -> Ok(None)
    Some(meta_map) ->
      case dict.get(meta_map, meta_protocol_version_key) {
        Error(Nil) -> Ok(None)
        Ok(dyn) ->
          decode.run(dyn, decode.string)
          |> result.map(Some)
          |> result.replace_error(Nil)
      }
  }
}

fn encode_rpc_id(maybe_id: Option(RpcId)) -> json.Json {
  case maybe_id {
    None -> json.null()
    Some(StringId(s)) -> json.string(s)
    Some(IntId(n)) -> json.int(n)
  }
}

fn server_info_meta() -> json.Json {
  json.object([
    #(
      meta_server_info_key,
      json.object([
        #("name", json.string(server_name)),
        #("version", json.string(server_version)),
      ]),
    ),
  ])
}

fn jsonrpc_result_response(
  status: Int,
  rpc_id: RpcId,
  result_json: json.Json,
) -> wisp.Response {
  json.object([
    #("jsonrpc", json.string("2.0")),
    #("id", encode_rpc_id(Some(rpc_id))),
    #("result", result_json),
  ])
  |> json.to_string
  |> wisp.json_response(status)
}

fn unsupported_version_response(
  maybe_id: Option(RpcId),
  requested: String,
) -> wisp.Response {
  let data =
    json.object([
      #("supported", json.array(supported_versions, json.string)),
      #("requested", json.string(requested)),
    ])

  jsonrpc_error_response(
    400,
    maybe_id,
    error_unsupported_protocol_version,
    "Unsupported protocol version",
    Some(data),
  )
}

fn jsonrpc_error_response(
  status: Int,
  maybe_id: Option(RpcId),
  code: Int,
  message: String,
  data: Option(json.Json),
) -> wisp.Response {
  let error_fields = case data {
    None -> [#("code", json.int(code)), #("message", json.string(message))]
    Some(d) -> [
      #("code", json.int(code)),
      #("message", json.string(message)),
      #("data", d),
    ]
  }

  let top_fields = case status == 403 && maybe_id == None {
    // Per MCP Streamable HTTP spec, 403 Invalid Origin JSON-RPC error omits `id`.
    True -> [
      #("jsonrpc", json.string("2.0")),
      #("error", json.object(error_fields)),
    ]
    False -> [
      #("jsonrpc", json.string("2.0")),
      #("id", encode_rpc_id(maybe_id)),
      #("error", json.object(error_fields)),
    ]
  }

  json.object(top_fields)
  |> json.to_string
  |> wisp.json_response(status)
}
