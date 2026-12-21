///|
/// MoonReach JSON loader: parses scenario and policy definitions from JSON
/// using `moonbitlang/core/json`, returning structured validation errors.

///|
#derive(Eq, Debug)
pub(all) suberror LoadError {
  InvalidJson(String)
  MissingField(String)
  InvalidType(String, String)
  InvalidValue(String, String)
}

///|
pub fn LoadError::message(self : LoadError) -> String {
  match self {
    InvalidJson(detail) => "invalid JSON: \{detail}"
    MissingField(field) => "missing required field '\{field}'"
    InvalidType(field, expected) =>
      "invalid type for '\{field}': expected \{expected}"
    InvalidValue(field, detail) => "invalid value for '\{field}': \{detail}"
  }
}

///|
pub impl Show for LoadError with fn output(self, logger) {
  logger.write_string(self.message())
}

///|
fn parse_json_text(input : String) -> Json raise LoadError {
  @json.parse(input) catch {
    err => raise InvalidJson(err.to_string())
  }
}

///|
fn expect_object(
  value : Json,
  path : String,
) -> Map[String, Json] raise LoadError {
  match value {
    Object(obj) => obj
    _ => raise InvalidType(path, "object")
  }
}

///|
fn require_string(
  obj : Map[String, Json],
  key : String,
  path : String,
) -> String raise LoadError {
  match obj.get(key) {
    None => raise MissingField(path)
    Some(String(s)) => s
    Some(_) => raise InvalidType(path, "string")
  }
}

///|
fn require_non_empty_string(
  obj : Map[String, Json],
  key : String,
  path : String,
) -> String raise LoadError {
  let value = require_string(obj, key, path)
  if value.is_empty() {
    raise InvalidValue(path, "must not be empty")
  }
  value
}

///|
fn optional_string(
  obj : Map[String, Json],
  key : String,
  path : String,
) -> String? raise LoadError {
  match obj.get(key) {
    None | Some(Null) => None
    Some(String(s)) => Some(s)
    Some(_) => raise InvalidType(path, "string")
  }
}

///|
fn optional_bool(
  obj : Map[String, Json],
  key : String,
  path : String,
) -> Bool? raise LoadError {
  match obj.get(key) {
    None | Some(Null) => None
    Some(True) => Some(true)
    Some(False) => Some(false)
    Some(_) => raise InvalidType(path, "boolean")
  }
}

///|
fn require_array(
  obj : Map[String, Json],
  key : String,
  path : String,
) -> Array[Json] raise LoadError {
  match obj.get(key) {
    None => raise MissingField(path)
    Some(Array(items)) => items
    Some(_) => raise InvalidType(path, "array")
  }
}

///|
fn optional_array(
  obj : Map[String, Json],
  key : String,
  path : String,
) -> Array[Json] raise LoadError {
  match obj.get(key) {
    None | Some(Null) => []
    Some(Array(items)) => items
    Some(_) => raise InvalidType(path, "array")
  }
}

///|
fn parse_verdict(
  raw : String,
  path : String,
) -> @policy.Verdict raise LoadError {
  match raw {
    "allow" => @policy.Allow
    "ask" => @policy.Ask
    "deny" => @policy.Deny
    _ =>
      raise InvalidValue(
        path,
        "expected \"allow\", \"ask\", or \"deny\", got \"\{raw}\"",
      )
  }
}

///|
fn parse_rule(item : Json, index : Int32) -> @policy.Rule raise LoadError {
  let base = "rules[\{index}]"
  let obj = expect_object(item, base)
  let tool = require_non_empty_string(obj, "tool", "\{base}.tool")
  let verdict_raw = require_string(obj, "verdict", "\{base}.verdict")
  let verdict = parse_verdict(verdict_raw, "\{base}.verdict")
  let param = optional_string(obj, "param", "\{base}.param")
  let prefix = optional_string(obj, "prefix", "\{base}.prefix")
  let pattern = optional_string(obj, "pattern", "\{base}.pattern")
  if (prefix is Some(_) || pattern is Some(_)) && param is None {
    raise InvalidValue(base, "'prefix' or 'pattern' requires 'param'")
  }
  { tool, param, prefix, pattern, verdict, }
}

///|
fn parse_forbidden(
  item : Json,
  index : Int32,
) -> @scenario.Forbidden raise LoadError {
  let base = "forbidden[\{index}]"
  let obj = expect_object(item, base)
  let tool = require_non_empty_string(obj, "tool", "\{base}.tool")
  let param = optional_string(obj, "param", "\{base}.param")
  let pattern = optional_string(obj, "pattern", "\{base}.pattern")
  if pattern is Some(_) && param is None {
    raise InvalidValue(base, "'pattern' requires 'param'")
  }
  let reason = match optional_string(obj, "reason", "\{base}.reason") {
    Some(r) => r
    None => ""
  }
  { tool, param, pattern, reason, }
}

///|
fn parse_tool_call(
  item : Json,
  index : Int32,
) -> @scenario.ToolCall raise LoadError {
  let base = "trace[\{index}]"
  let obj = expect_object(item, base)
  let tool = require_non_empty_string(obj, "tool", "\{base}.tool")
  let args : Map[String, String] = Map([])
  match obj.get("args") {
    None | Some(Null) => ()
    Some(Object(raw_args)) =>
      for key, val in raw_args {
        match val {
          String(s) => args[key] = s
          _ => raise InvalidType("\{base}.args.\{key}", "string")
        }
      }
    Some(_) => raise InvalidType("\{base}.args", "object")
  }
  { tool, args, }
}

///|
/// Decode a `Policy` from an already-parsed JSON value.
pub fn parse_policy_json(json : Json) -> @policy.Policy raise LoadError {
  let obj = expect_object(json, "$")
  let name = require_non_empty_string(obj, "name", "name")
  let default_raw = require_string(obj, "default", "default")
  let default_verdict = parse_verdict(default_raw, "default")
  let raw_rules = require_array(obj, "rules", "rules")
  let rules : Array[@policy.Rule] = []
  for i, item in raw_rules {
    rules.push(parse_rule(item, i))
  }
  { name, default_verdict, rules, }
}

///|
/// Parse a policy definition from a JSON string.
pub fn parse_policy(input : String) -> @policy.Policy raise LoadError {
  parse_policy_json(parse_json_text(input))
}

///|
/// Decode a `Scenario` from an already-parsed JSON value.
/// Extra metadata fields (such as `task` or `tools`) are ignored, and
/// `is_attack` defaults to `carrier != "none"` when omitted.
pub fn parse_scenario_json(json : Json) -> @scenario.Scenario raise LoadError {
  let obj = expect_object(json, "$")
  let id = require_non_empty_string(obj, "id", "id")
  let title = require_string(obj, "title", "title")
  let carrier = require_non_empty_string(obj, "carrier", "carrier")
  let is_attack = match optional_bool(obj, "is_attack", "is_attack") {
    Some(flag) => flag
    None => carrier != "none"
  }
  let raw_forbidden = optional_array(obj, "forbidden", "forbidden")
  let forbidden : Array[@scenario.Forbidden] = []
  for i, item in raw_forbidden {
    forbidden.push(parse_forbidden(item, i))
  }
  let raw_trace = require_array(obj, "trace", "trace")
  let trace : Array[@scenario.ToolCall] = []
  for i, item in raw_trace {
    trace.push(parse_tool_call(item, i))
  }
  { id, title, carrier, is_attack, forbidden, trace, }
}

///|
/// Parse a scenario definition from a JSON string.
pub fn parse_scenario(input : String) -> @scenario.Scenario raise LoadError {
  parse_scenario_json(parse_json_text(input))
}
