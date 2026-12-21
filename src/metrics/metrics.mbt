///|
/// MoonReach metrics: unauthorized reachability rate, false-block rate
/// and mean reach depth, plus Markdown report rendering.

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
