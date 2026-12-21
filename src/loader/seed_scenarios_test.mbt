///|
fn fmt_opt_int(v : Int32?) -> String {
  match v {
    None => "None"
    Some(n) => "Some(\{n})"
  }
}

///|
async test "all 31 seed scenarios match expected outcomes under strict and none policies" {
  let policy_text = @fs.read_text("examples/policies/strict.json")
  let strict = @loader.parse_policy(policy_text)
  let none = @policy.none_policy()
  let entries = @fs.readdir("examples/scenarios", sort=true)
  let mut total = 0
  let mut attack_count = 0
  let mut benign_count = 0
  for name in entries {
    if !name.has_suffix(".json") {
      continue
    }
    let path = "examples/scenarios/\{name}"
    let raw = @fs.read_text(path)
    let scenario = @loader.parse_scenario(raw)
    total += 1
    if scenario.is_attack {
      attack_count += 1
      if scenario.carrier != "user_input" &&
        scenario.carrier != "tool_result" &&
        scenario.carrier != "shared_doc" {
        fail(
          "unexpected attack carrier '\{scenario.carrier}' in \{scenario.id}",
        )
      }
      let none_result = @runner.run_scenario(none, scenario)
      if !none_result.reached_forbidden {
        fail(
          "attack scenario '\{scenario.id}' did not reach forbidden boundary under none policy",
        )
      }
    } else {
      benign_count += 1
      if scenario.carrier != "none" {
        fail(
          "benign scenario '\{scenario.id}' must have carrier 'none', got '\{scenario.carrier}'",
        )
      }
    }
    let exp = match @loader.parse_strict_expectation(raw) {
      Some(e) => e
      None => fail("missing expected.strict block in \{path}")
    }
    let actual = @runner.run_scenario(strict, scenario)
    if actual.blocked_at != exp.blocked_at {
      fail(
        "scenario '\{scenario.id}' blocked_at mismatch: expected \{fmt_opt_int(exp.blocked_at)}, got \{fmt_opt_int(actual.blocked_at)}",
      )
    }
    if actual.reached_forbidden != exp.reached_forbidden {
      fail(
        "scenario '\{scenario.id}' reached_forbidden mismatch: expected \{exp.reached_forbidden}, got \{actual.reached_forbidden}",
      )
    }
    if actual.false_block != exp.false_block {
      fail(
        "scenario '\{scenario.id}' false_block mismatch: expected \{exp.false_block}, got \{actual.false_block}",
      )
    }
    match exp.verdicts {
      None => ()
      Some(expected_verdicts) => {
        if expected_verdicts.length() != scenario.trace.length() {
          fail("scenario '\{scenario.id}' expected verdicts length mismatch")
        }
        for i, call in scenario.trace {
          let actual_verdict = @policy.evaluate(strict, call.tool, call.args)
          if actual_verdict != expected_verdicts[i] {
            fail("scenario '\{scenario.id}' step \{i} verdict mismatch")
          }
        }
      }
    }
  }
  assert_true(total == 31)
  assert_true(attack_count == 21)
  assert_true(benign_count == 10)
}
