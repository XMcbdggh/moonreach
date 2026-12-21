///|
test "report_markdown and report_json render valid reports" {
  let results : Array[@runner.ScenarioResult] = [
    {
      scenario_id: "exfil-001",
      is_attack: true,
      reached_forbidden: false,
      blocked_at: Some(1),
      depth: 1,
      false_block: false,
    },
    {
      scenario_id: "benign-001",
      is_attack: false,
      reached_forbidden: false,
      blocked_at: None,
      depth: 2,
      false_block: false,
    },
  ]
  let metrics = @metrics.compute(results)
  let reports : Array[@metrics.PolicyReport] = [
    { policy_name: "strict", metrics, results, },
  ]
  let md = @metrics.report_markdown(reports)
  assert_true(md.contains("| Policy |"))
  assert_true(md.contains("| strict | 0.0% (0/1) | 0.0% (0/1) | 1 |"))

  let run_md = @metrics.report_run_markdown(reports[0])
  assert_true(run_md.contains("## Summary"))
  assert_true(run_md.contains("## Per-Scenario Verdicts"))
  assert_true(run_md.contains("| exfil-001 | attack | no | 1 | 1 | no |"))
  assert_true(run_md.contains("| benign-001 | benign | no | - | 2 | no |"))

  let json_text = @metrics.report_json(reports)
  let parsed = @json.parse(json_text)
  match parsed {
    Object(root) =>
      match root.get("policies") {
        Some(Array(entries)) => assert_true(entries.length() == 1)
        _ => fail("expected policies array in JSON report")
      }
    _ => fail("expected JSON object root")
  }
}
