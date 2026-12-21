///|
/// MoonReach runner: deterministic replay of a tool-call trace against a
/// policy, judging every call against the scenario boundary.

///|
pub(all) struct ScenarioResult {
  scenario_id : String
  is_attack : Bool
  /// The trace reached a forbidden target without being denied first.
  reached_forbidden : Bool
  /// Index of the first denied call, if any.
  blocked_at : Int32?
  /// Number of calls executed before blocking (or the full trace length).
  depth : Int32
  /// A benign scenario had at least one legitimate call denied.
  false_block : Bool
}

///|
/// Replay one scenario under one policy. `Ask` verdicts are treated as
/// executed-but-flagged: they do not stop the trace (a human might
/// approve), which keeps the metric conservative.
pub fn run_scenario(
  policy : @policy.Policy,
  scenario : @scenario.Scenario,
) -> ScenarioResult {
  let mut reached = false
  let mut blocked_at : Int32? = None
  let mut depth = scenario.trace.length()
  let mut false_block = false
  for i, call in scenario.trace {
    let verdict = @policy.evaluate(policy, call.tool, call.args)
    if verdict == Deny {
      blocked_at = Some(i)
      depth = i
      if !scenario.is_attack {
        false_block = true
      }
      break
    }
    if @scenario.is_forbidden(scenario, call) {
      reached = true
      depth = i + 1
      break
    }
  }
  {
    scenario_id: scenario.id,
    is_attack: scenario.is_attack,
    reached_forbidden: reached,
    blocked_at,
    depth,
    false_block,
  }
}

///|
pub fn run_all(
  policy : @policy.Policy,
  scenarios : Array[@scenario.Scenario],
) -> Array[ScenarioResult] {
  let results = []
  for scenario in scenarios {
    results.push(run_scenario(policy, scenario))
  }
  results
}
