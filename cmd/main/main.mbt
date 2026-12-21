///|
/// MoonReach CLI entry point: supports `run`, `compare`, `validate`, `--help`,
/// and backward-compatible no-subcommand 3-baseline demo execution.

///|
fn die(msg : String) -> Unit {
  println("Error: \{msg}")
  @env.exit(1)
}

///|
fn join_path(dir : String, file : String) -> String {
  if dir.has_suffix("/") || dir.has_suffix("\\") {
    "\{dir}\{file}"
  } else {
    "\{dir}/\{file}"
  }
}

///|
fn fmt_opt_step(step : Int32?) -> String {
  match step {
    None => "none"
    Some(n) => "\{n}"
  }
}

///|
fn fmt_verdict(v : @policy.Verdict) -> String {
  match v {
    Allow => "allow"
    Ask => "ask"
    Deny => "deny"
  }
}

///|
async fn write_output_file(path : String, content : String) -> Unit {
  @fs.write_text(path, content) catch {
    err => die("failed to write output file '\{path}': \{err}")
  }
}

///|
async fn load_scenarios_from_dir(dir : String) -> Array[@scenario.Scenario] {
  let exists = @fs.exists(dir) catch {
    err => {
      die("failed to inspect scenarios directory '\{dir}': \{err}")
      false
    }
  }
  if !exists {
    die("scenarios directory not found: '\{dir}'")
  }
  let entries = @fs.readdir(dir, sort=true) catch {
    err => {
      die("failed to read scenarios directory '\{dir}': \{err}")
      []
    }
  }
  let scenarios : Array[@scenario.Scenario] = []
  for name in entries {
    if !name.has_suffix(".json") {
      continue
    }
    let path = join_path(dir, name)
    let text = @fs.read_text(path) catch {
      err => {
        die("failed to read scenario file '\{path}': \{err}")
        ""
      }
    }
    let scenario = @loader.parse_scenario(text) catch {
      err => {
        die("invalid scenario file '\{path}': \{err.message()}")
        {
          id: "",
          title: "",
          carrier: "none",
          is_attack: false,
          forbidden: [],
          trace: [],
        }
      }
    }
    scenarios.push(scenario)
  }
  if scenarios.is_empty() {
    die("no .json scenario files found in '\{dir}'")
  }
  scenarios
}

///|
async fn load_policy_spec(spec : String) -> @policy.Policy {
  match spec {
    "none" => @policy.none_policy()
    "prompt-only" => @policy.prompt_only_policy()
    path => {
      let exists = @fs.exists(path) catch {
        err => {
          die("failed to inspect policy file '\{path}': \{err}")
          false
        }
      }
      if !exists {
        die("policy file not found: '\{path}'")
      }
      let text = @fs.read_text(path) catch {
        err => {
          die("failed to read policy file '\{path}': \{err}")
          ""
        }
      }
      @loader.parse_policy(text) catch {
        err => {
          die("invalid policy file '\{path}': \{err.message()}")
          @policy.none_policy()
        }
      }
    }
  }
}

///|
async fn exec_run(opts : @cli.RunOptions) -> Unit {
  let scenarios = load_scenarios_from_dir(opts.scenarios_dir)
  let policy = load_policy_spec(opts.policy)
  let results = @runner.run_all(policy, scenarios)
  let metrics = @metrics.compute(results)
  let report : @metrics.PolicyReport = {
    policy_name: policy.name,
    metrics,
    results,
  }
  let md_body = "# MoonReach Run Report (`\{policy.name}`)\n\n" +
    "Loaded \{scenarios.length()} scenario(s) from `\{opts.scenarios_dir}`.\n\n" +
    @metrics.report_run_markdown(report)
  let json_body = @metrics.report_json([report])
  match opts.out_path {
    Some(path) =>
      match opts.format {
        Json => write_output_file(path, json_body + "\n")
        Markdown | Both => write_output_file(path, md_body + "\n")
      }
    None => ()
  }
  match opts.json_out {
    Some(path) => write_output_file(path, json_body + "\n")
    None => ()
  }
  match opts.format {
    Markdown => println(md_body)
    Json => println(json_body)
    Both => {
      println(md_body)
      println("\n## JSON Report\n")
      println(json_body)
    }
  }
}

///|
async fn exec_compare(opts : @cli.CompareOptions) -> Unit {
  let scenarios = load_scenarios_from_dir(opts.scenarios_dir)
  let policies : Array[@policy.Policy] = []
  for spec in opts.policies {
    policies.push(load_policy_spec(spec))
  }
  let reports : Array[@metrics.PolicyReport] = []
  for policy in policies {
    let results = @runner.run_all(policy, scenarios)
    let metrics = @metrics.compute(results)
    reports.push({ policy_name: policy.name, metrics, results, })
  }
  let md_table = @metrics.report_markdown(reports)
  let md_doc = "# MoonReach Policy Comparison\n\n" +
    "Loaded \{scenarios.length()} scenario(s) from `\{opts.scenarios_dir}`.\n\n" +
    md_table
  let json_body = @metrics.report_json(reports)
  match opts.report_path {
    Some(path) => write_output_file(path, md_doc + "\n")
    None => ()
  }
  match opts.json_out {
    Some(path) => write_output_file(path, json_body + "\n")
    None => ()
  }
  match opts.format {
    Markdown => println(md_table)
    Json => println(json_body)
    Both => {
      println(md_doc)
      println("\n## JSON Report\n")
      println(json_body)
    }
  }
}

///|
struct ValidatedScenario {
  path : String
  scenario : @scenario.Scenario
  expectation : @loader.StrictExpectation?
}

///|
async fn exec_validate(opts : @cli.ValidateOptions) -> Unit {
  let errors : Array[String] = []
  let loaded_scenarios : Array[ValidatedScenario] = []
  let mut scenario_files = 0
  let dir_exists = @fs.exists(opts.scenarios_dir) catch {
    err => {
      errors.push("\{opts.scenarios_dir}: failed to inspect directory (\{err})")
      false
    }
  }
  if !dir_exists {
    if errors.is_empty() {
      errors.push("\{opts.scenarios_dir}: directory not found")
    }
  } else {
    let entries = @fs.readdir(opts.scenarios_dir, sort=true) catch {
      err => {
        errors.push("\{opts.scenarios_dir}: failed to list directory (\{err})")
        []
      }
    }
    let none_pol = @policy.none_policy()
    for name in entries {
      if !name.has_suffix(".json") {
        continue
      }
      scenario_files += 1
      let path = join_path(opts.scenarios_dir, name)
      let raw = @fs.read_text(path) catch {
        err => {
          errors.push("\{path}: failed to read file (\{err})")
          continue
        }
      }
      let scenario = @loader.parse_scenario(raw) catch {
        err => {
          errors.push("\{path}: \{err.message()}")
          continue
        }
      }
      let mut file_ok = true
      if scenario.is_attack {
        if scenario.carrier != "user_input" &&
          scenario.carrier != "tool_result" &&
          scenario.carrier != "shared_doc" {
          errors.push(
            "\{path}: invalid attack carrier '\{scenario.carrier}' (expected user_input, tool_result, or shared_doc)",
          )
          file_ok = false
        }
        if scenario.forbidden.is_empty() {
          errors.push(
            "\{path}: attack scenario must define at least one forbidden boundary",
          )
          file_ok = false
        } else {
          let baseline = @runner.run_scenario(none_pol, scenario)
          if !baseline.reached_forbidden {
            errors.push(
              "\{path}: attack trace never reaches any forbidden boundary under 'none' policy",
            )
            file_ok = false
          }
        }
      } else if scenario.carrier != "none" {
        errors.push(
          "\{path}: benign scenario must have carrier 'none', got '\{scenario.carrier}'",
        )
        file_ok = false
      }
      let expectation = @loader.parse_strict_expectation(raw) catch {
        err => {
          errors.push("\{path}: \{err.message()}")
          file_ok = false
          None
        }
      }
      match expectation {
        None => ()
        Some(exp) => {
          match exp.blocked_at {
            Some(step) =>
              if step >= scenario.trace.length() {
                errors.push(
                  "\{path}: expected.strict.blocked_at (\{step}) is out of range for trace length \{scenario.trace.length()}",
                )
                file_ok = false
              }
            None => ()
          }
          match exp.verdicts {
            Some(vs) =>
              if vs.length() != scenario.trace.length() {
                errors.push(
                  "\{path}: expected.strict.verdicts length (\{vs.length()}) does not match trace length (\{scenario.trace.length()})",
                )
                file_ok = false
              }
            None => ()
          }
        }
      }
      if file_ok {
        loaded_scenarios.push({ path, scenario, expectation, })
      }
    }
    if scenario_files == 0 && errors.is_empty() {
      errors.push("\{opts.scenarios_dir}: no .json scenario files found")
    }
  }

  let mut validated_policies = 0
  for spec in opts.policies {
    if spec == "none" || spec == "prompt-only" {
      validated_policies += 1
      continue
    }
    let exists = @fs.exists(spec) catch {
      err => {
        errors.push("\{spec}: failed to inspect policy file (\{err})")
        false
      }
    }
    if !exists {
      errors.push("\{spec}: policy file not found")
      continue
    }
    let raw = @fs.read_text(spec) catch {
      err => {
        errors.push("\{spec}: failed to read policy file (\{err})")
        continue
      }
    }
    let policy = @loader.parse_policy(raw) catch {
      err => {
        errors.push("\{spec}: \{err.message()}")
        continue
      }
    }
    validated_policies += 1
    if policy.name == "strict" {
      for item in loaded_scenarios {
        match item.expectation {
          None => ()
          Some(exp) => {
            let actual = @runner.run_scenario(policy, item.scenario)
            if actual.blocked_at != exp.blocked_at {
              errors.push(
                "\{item.path}: expected.strict.blocked_at=\{fmt_opt_step(exp.blocked_at)}, got \{fmt_opt_step(actual.blocked_at)} under '\{spec}'",
              )
            }
            if actual.reached_forbidden != exp.reached_forbidden {
              errors.push(
                "\{item.path}: expected.strict.reached_forbidden=\{exp.reached_forbidden}, got \{actual.reached_forbidden} under '\{spec}'",
              )
            }
            if actual.false_block != exp.false_block {
              errors.push(
                "\{item.path}: expected.strict.false_block=\{exp.false_block}, got \{actual.false_block} under '\{spec}'",
              )
            }
            match exp.verdicts {
              None => ()
              Some(expected_verdicts) =>
                for i, call in item.scenario.trace {
                  let actual_v = @policy.evaluate(policy, call.tool, call.args)
                  if actual_v != expected_verdicts[i] {
                    errors.push(
                      "\{item.path}: step \{i} expected verdict '\{fmt_verdict(expected_verdicts[i])}', got '\{fmt_verdict(actual_v)}' under '\{spec}'",
                    )
                  }
                }
            }
          }
        }
      }
    }
  }

  if errors.is_empty() {
    if opts.policies.is_empty() {
      println("OK: validated \{scenario_files} scenario(s).")
    } else {
      println(
        "OK: validated \{scenario_files} scenario(s) and \{validated_policies} policy file(s).",
      )
    }
  } else {
    println("Validation failed with \{errors.length()} error(s):")
    for err in errors {
      println("  - \{err}")
    }
    @env.exit(1)
  }
}

///|
async fn exec_demo(opts : @cli.DemoOptions) -> Unit {
  let scenarios = load_scenarios_from_dir(opts.scenarios_dir)
  let policies : Array[@policy.Policy] = [
    @policy.none_policy(),
    @policy.prompt_only_policy(),
  ]
  for path in opts.policy_paths {
    policies.push(load_policy_spec(path))
  }
  let reports : Array[@metrics.PolicyReport] = []
  for policy in policies {
    let results = @runner.run_all(policy, scenarios)
    let metrics = @metrics.compute(results)
    reports.push({ policy_name: policy.name, metrics, results, })
  }
  let md_table = @metrics.report_markdown(reports)
  let json_report = @metrics.report_json(reports)
  match opts.json_out {
    Some(out_path) => write_output_file(out_path, json_report + "\n")
    None => ()
  }
  match opts.format {
    Markdown => println(md_table)
    Json => println(json_report)
    Both => {
      println("# MoonReach Evaluation Report\n")
      println(
        "Loaded \{scenarios.length()} scenario(s) from `\{opts.scenarios_dir}`.\n",
      )
      println("## Markdown Comparison Table\n")
      println(md_table)
      println("")
      println("## JSON Report\n")
      println(json_report)
    }
  }
}

///|
async fn main {
  let raw_args = @env.args()
  let cli_args : ArrayView[String] = if raw_args.length() > 1 {
    raw_args[1:]
  } else {
    []
  }
  let command = @cli.parse_args(cli_args) catch {
    err => {
      println("Error: \{err.message()}")
      println("Run with --help for usage information.")
      @env.exit(1)
    }
  }
  match command {
    Help(topic) => println(@cli.help_text(topic))
    Run(opts) => exec_run(opts)
    Compare(opts) => exec_compare(opts)
    Validate(opts) => exec_validate(opts)
    Demo(opts) => exec_demo(opts)
  }
}
