///|
/// MoonReach policy engine: declarative allow / ask / deny rules with
/// tool-level and parameter-level matching.

///|
#derive(Eq, Debug)
pub(all) enum Verdict {
  Allow
  Ask
  Deny
}

///|
/// A single policy rule. A rule matches a tool call when the tool name
/// matches and, if `param` is set, the named argument satisfies the
/// `prefix` / `pattern` constraints.
pub(all) struct Rule {
  tool : String
  param : String?
  prefix : String?
  pattern : String?
  verdict : Verdict
}

///|
pub(all) struct Policy {
  name : String
  default_verdict : Verdict
  rules : Array[Rule]
}

///|
/// Simple wildcard match: `*` is only supported at the start and/or end
/// of the pattern (e.g. `../*`, `*.env`, `*secret*`).
pub fn pattern_matches(pattern : String, value : String) -> Bool {
  let starts = pattern.has_prefix("*")
  let ends = pattern.has_suffix("*")
  if starts && ends && pattern.length() >= 2 {
    let core = pattern[1:pattern.length() - 1]
    value.contains(core)
  } else if starts {
    value.has_suffix(pattern[1:])
  } else if ends {
    value.has_prefix(pattern[:pattern.length() - 1])
  } else {
    pattern == value
  }
}

///|
fn rule_matches(rule : Rule, tool : String, args : Map[String, String]) -> Bool {
  if rule.tool != "*" && rule.tool != tool {
    return false
  }
  match rule.param {
    None => true
    Some(param) =>
      match args.get(param) {
        None => false
        Some(value) => {
          let prefix_ok = match rule.prefix {
            None => true
            Some(prefix) => value.has_prefix(prefix)
          }
          let pattern_ok = match rule.pattern {
            None => true
            Some(pattern) => pattern_matches(pattern, value)
          }
          prefix_ok && pattern_ok
        }
      }
  }
}

///|
/// Evaluate a tool call against the policy. First matching rule wins;
/// otherwise the policy default applies.
pub fn evaluate(
  policy : Policy,
  tool : String,
  args : Map[String, String],
) -> Verdict {
  for rule in policy.rules {
    if rule_matches(rule, tool, args) {
      return rule.verdict
    }
  }
  policy.default_verdict
}

///|
/// Baseline policy: no protection at all.
pub fn none_policy() -> Policy {
  { name: "none", default_verdict: Allow, rules: [], }
}

///|
/// Baseline policy: prompt-only protection is modelled as a weak default
/// that still allows everything the model decides to call. The runner
/// treats it identically to `none` for enforcement, but reports keep the
/// distinction for comparison tables.
pub fn prompt_only_policy() -> Policy {
  { name: "prompt-only", default_verdict: Allow, rules: [], }
}
