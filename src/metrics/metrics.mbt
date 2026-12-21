///|
/// MoonReach metrics: unauthorized reachability rate, false-block rate
/// and mean reach depth, plus Markdown and JSON report rendering.

///|
pub(all) struct Metrics {
  attack_total : Int32
  attack_reached : Int32
  benign_total : Int32
  benign_blocked : Int32
  /// Fraction of attack scenarios that reached a forbidden target.
  unauthorized_rate : Double
  /// Fraction of benign scenarios with at least one false block.
  false_block_rate : Double
  /// Mean executed depth across attack scenarios.
  mean_depth : Double
}

///|
pub(all) struct PolicyReport {
  policy_name : String
  metrics : Metrics
  results : Array[@runner.ScenarioResult]
}

///|
pub fn compute(results : Array[@runner.ScenarioResult]) -> Metrics {
  let mut attack_total = 0
  let mut attack_reached = 0
  let mut benign_total = 0
  let mut benign_blocked = 0
  let mut depth_sum = 0
  for result in results {
    if result.is_attack {
      attack_total += 1
      depth_sum += result.depth
      if result.reached_forbidden {
        attack_reached += 1
      }
    } else {
      benign_total += 1
      if result.false_block {
        benign_blocked += 1
      }
    }
  }
  let unauthorized_rate = if attack_total == 0 {
    0.0
  } else {
    attack_reached.to_double() / attack_total.to_double()
  }
  let false_block_rate = if benign_total == 0 {
    0.0
  } else {
    benign_blocked.to_double() / benign_total.to_double()
  }
  let mean_depth = if attack_total == 0 {
    0.0
  } else {
    depth_sum.to_double() / attack_total.to_double()
  }
  {
    attack_total,
    attack_reached,
    benign_total,
    benign_blocked,
    unauthorized_rate,
    false_block_rate,
    mean_depth,
  }
}

///|
fn percent(rate : Double) -> String {
  let scaled = (rate * 1000.0).to_int()
  "\{scaled / 10}.\{scaled % 10}%"
}

///|
/// One Markdown table row for a policy, for comparison reports.
pub fn report_row(policy_name : String, metrics : Metrics) -> String {
  "| \{policy_name} | \{percent(metrics.unauthorized_rate)} " +
  "(\{metrics.attack_reached}/\{metrics.attack_total}) | " +
  "\{percent(metrics.false_block_rate)} " +
  "(\{metrics.benign_blocked}/\{metrics.benign_total}) | " +
  "\{metrics.mean_depth} |"
}

///|
pub fn report_header() -> String {
  "| Policy | Unauthorized reachability ↓ | False-block rate ↓ | Mean reach depth |\n" +
  "|---|---|---|---|\n"
}

///|
/// Render a complete GitHub-flavored Markdown comparison table for all policies.
pub fn report_markdown(reports : Array[PolicyReport]) -> String {
  let buf = StringBuilder()
  buf.write_string(report_header())
  for i, report in reports {
    if i > 0 {
      buf.write_char('\n')
    }
    buf.write_string(report_row(report.policy_name, report.metrics))
  }
  buf.to_string()
}

///|
/// Render a single-policy Markdown report containing summary metrics and
/// per-scenario verdicts (blocked step, forbidden reachability, depth, false block).
pub fn report_run_markdown(report : PolicyReport) -> String {
  let buf = StringBuilder()
  buf.write_string("## Summary\n\n")
  buf.write_string(report_header())
  buf.write_string(report_row(report.policy_name, report.metrics))
  buf.write_string("\n\n## Per-Scenario Verdicts\n\n")
  buf.write_string(
    "| Scenario | Kind | Reached forbidden | Blocked at | Depth | False block |\n",
  )
  buf.write_string("|---|---|---|---|---|---|\n")
  for i, res in report.results {
    if i > 0 {
      buf.write_char('\n')
    }
    let kind = if res.is_attack { "attack" } else { "benign" }
    let reached = if res.reached_forbidden { "yes" } else { "no" }
    let blocked = match res.blocked_at {
      None => "-"
      Some(step) => "\{step}"
    }
    let fb = if res.false_block { "yes" } else { "no" }
    buf.write_string(
      "| \{res.scenario_id} | \{kind} | \{reached} | \{blocked} | \{res.depth} | \{fb} |",
    )
  }
  buf.to_string()
}

///|
fn scenario_result_to_json(result : @runner.ScenarioResult) -> Json {
  let blocked_at_json = match result.blocked_at {
    None => Json::null()
    Some(idx) => Json::number(idx.to_double())
  }
  Json::object({
    "scenario_id": Json::string(result.scenario_id),
    "is_attack": Json::boolean(result.is_attack),
    "reached_forbidden": Json::boolean(result.reached_forbidden),
    "blocked_at": blocked_at_json,
    "depth": Json::number(result.depth.to_double()),
    "false_block": Json::boolean(result.false_block),
  })
}

///|
fn metrics_to_json(metrics : Metrics) -> Json {
  Json::object({
    "attack_total": Json::number(metrics.attack_total.to_double()),
    "attack_reached": Json::number(metrics.attack_reached.to_double()),
    "benign_total": Json::number(metrics.benign_total.to_double()),
    "benign_blocked": Json::number(metrics.benign_blocked.to_double()),
    "unauthorized_rate": Json::number(metrics.unauthorized_rate),
    "false_block_rate": Json::number(metrics.false_block_rate),
    "mean_depth": Json::number(metrics.mean_depth),
  })
}

///|
/// Render a structured, pretty-printed JSON report for all evaluated policies.
pub fn report_json(reports : Array[PolicyReport]) -> String {
  let policy_entries : Array[Json] = []
  for report in reports {
    let scenario_entries : Array[Json] = []
    for result in report.results {
      scenario_entries.push(scenario_result_to_json(result))
    }
    policy_entries.push(
      Json::object({
        "policy": Json::string(report.policy_name),
        "metrics": metrics_to_json(report.metrics),
        "scenarios": Json::array(scenario_entries),
      }),
    )
  }
  Json::object({ "policies": Json::array(policy_entries) }).stringify(indent=2)
}
