///|
fn parse_cli_err(args : Array[String]) -> @cli.CliError raise {
  let _ = @cli.parse_args(args) catch { err => return err }
  fail("expected CliError")
}

///|
test "parse run subcommand" {
  let cmd = @cli.parse_args([
    "run", "examples/scenarios", "--policy", "examples/policies/strict.json", "--format",
    "both", "--out", "report.md",
  ])
  assert_true(
    cmd ==
    @cli.Run({
      scenarios_dir: "examples/scenarios",
      policy: "examples/policies/strict.json",
      format: @cli.Both,
      out_path: Some("report.md"),
      json_out: None,
    }),
  )
}

///|
test "parse compare subcommand" {
  let cmd = @cli.parse_args([
    "compare", "examples/scenarios", "--policies", "none,prompt-only,examples/policies/strict.json",
    "--report", "report.md", "--json-out", "report.json",
  ])
  assert_true(
    cmd ==
    @cli.Compare({
      scenarios_dir: "examples/scenarios",
      policies: ["none", "prompt-only", "examples/policies/strict.json"],
      format: @cli.Markdown,
      report_path: Some("report.md"),
      json_out: Some("report.json"),
    }),
  )
}

///|
test "parse validate subcommand" {
  let cmd = @cli.parse_args([
    "validate", "examples/scenarios", "--policy", "examples/policies/strict.json",
  ])
  assert_true(
    cmd ==
    @cli.Validate({
      scenarios_dir: "examples/scenarios",
      policies: ["examples/policies/strict.json"],
    }),
  )
  let without_policy = @cli.parse_args(["validate", "examples/scenarios"])
  assert_true(
    without_policy ==
    @cli.Validate({ scenarios_dir: "examples/scenarios", policies: [], }),
  )
}

///|
test "parse backward-compatible demo mode" {
  let empty = @cli.parse_args([])
  assert_true(
    empty ==
    @cli.Demo({
      scenarios_dir: "examples/scenarios",
      policy_paths: ["examples/policies/strict.json"],
      format: @cli.Both,
      json_out: None,
    }),
  )
  let legacy = @cli.parse_args(["--format", "markdown"])
  assert_true(
    legacy ==
    @cli.Demo({
      scenarios_dir: "examples/scenarios",
      policy_paths: ["examples/policies/strict.json"],
      format: @cli.Markdown,
      json_out: None,
    }),
  )
}

///|
test "parse help flags and help text" {
  assert_true(@cli.parse_args(["--help"]) == @cli.Help(@cli.General))
  assert_true(@cli.parse_args(["run", "--help"]) == @cli.Help(@cli.Run))
  assert_true(@cli.parse_args(["compare", "-h"]) == @cli.Help(@cli.Compare))
  assert_true(
    @cli.parse_args(["validate", "--help"]) == @cli.Help(@cli.Validate),
  )
  assert_true(@cli.help_text(@cli.General).contains("validate"))
  assert_true(@cli.help_text(@cli.Run).contains("--policy"))
  assert_true(@cli.help_text(@cli.Compare).contains("--policies"))
  assert_true(@cli.help_text(@cli.Validate).contains("validate"))
}

///|
test "parse errors for missing args, unknown options, and bad values" {
  assert_true(
    parse_cli_err(["run", "examples/scenarios"]) ==
    @cli.MissingArgument("--policy <policy.json>"),
  )
  assert_true(
    parse_cli_err(["run", "--policy", "p.json"]) ==
    @cli.MissingArgument("<scenarios_dir>"),
  )
  assert_true(
    parse_cli_err(["compare", "examples/scenarios"]) ==
    @cli.MissingArgument("--policies <p1,p2,...>"),
  )
  assert_true(
    parse_cli_err(["validate"]) == @cli.MissingArgument("<scenarios_dir>"),
  )
  assert_true(
    parse_cli_err(["run", "examples/scenarios", "--policy", "p.json", "--bogus"]) ==
    @cli.UnknownOption("--bogus"),
  )
  assert_true(
    parse_cli_err(["unknown-cmd"]) == @cli.UnknownCommand("unknown-cmd"),
  )
  match
    parse_cli_err([
      "run", "examples/scenarios", "--policy", "p.json", "--format", "xml",
    ]) {
    @cli.InvalidValue(flag, detail) => {
      assert_true(flag == "--format")
      assert_true(detail.contains("xml"))
    }
    _ => fail("expected InvalidValue for --format")
  }
  match
    parse_cli_err(["compare", "examples/scenarios", "--policies", "none,"]) {
    @cli.InvalidValue(flag, _) => assert_true(flag == "--policies")
    _ => fail("expected InvalidValue for trailing comma in --policies")
  }
}
