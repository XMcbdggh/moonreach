///|
/// MoonReach demo / CLI entry point: loads scenario and policy JSON files
/// from disk, replays all scenarios under baseline + loaded policies, and
/// outputs a Markdown comparison table and a structured JSON report.

///|
struct Config {
  scenarios_dir : String
  policy_paths : Array[String]
  format : String
  json_out : String?
}

///|
fn parse_args() -> Config {
  let mut scenarios_dir = "examples/scenarios"
  let policy_paths : Array[String] = []
  let mut format = "both"
  let mut json_out : String? = None
  let raw_args = @env.args()
  let mut i = 1
  while i < raw_args.length() {
    match raw_args[i] {
      "--scenarios" => {
        if i + 1 >= raw_args.length() {
          println("Error: --scenarios requires a directory path")
          @env.exit(1)
        }
        scenarios_dir = raw_args[i + 1]
        i += 2
      }
      "--policy" => {
        if i + 1 >= raw_args.length() {
          println("Error: --policy requires a file path")
          @env.exit(1)
        }
        policy_paths.push(raw_args[i + 1])
        i += 2
      }
      "--format" => {
        if i + 1 >= raw_args.length() {
          println("Error: --format requires one of: markdown, json, both")
          @env.exit(1)
        }
        let value = raw_args[i + 1]
        if value != "markdown" && value != "json" && value != "both" {
          println(
            "Error: invalid --format '\{value}' (expected markdown, json, or both)",
          )
          @env.exit(1)
        }
        format = value
        i += 2
      }
      "--json-out" => {
        if i + 1 >= raw_args.length() {
          println("Error: --json-out requires an output file path")
          @env.exit(1)
        }
        json_out = Some(raw_args[i + 1])
        i += 2
      }
      other => {
        println("Error: unknown argument '\{other}'")
        println(
          "Usage: moon run cmd/main -- [--scenarios DIR] [--policy FILE]... [--format markdown|json|both] [--json-out FILE]",
        )
        @env.exit(1)
      }
    }
  }
  if policy_paths.is_empty() {
    policy_paths.push("examples/policies/strict.json")
  }
  { scenarios_dir, policy_paths, format, json_out, }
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
async fn load_scenarios_from_dir(dir : String) -> Array[@scenario.Scenario] {
  let entries = @fs.readdir(dir, sort=true) catch {
    err => {
      println("Error: failed to read scenarios directory '\{dir}': \{err}")
      @env.exit(1)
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
        println("Error: failed to read scenario file '\{path}': \{err}")
        @env.exit(1)
      }
    }
    let scenario = @loader.parse_scenario(text) catch {
      err => {
        println(
          "Error: failed to parse scenario file '\{path}': \{err.message()}",
        )
        @env.exit(1)
      }
    }
    scenarios.push(scenario)
  }
  if scenarios.is_empty() {
    println("Error: no .json scenario files found in '\{dir}'")
    @env.exit(1)
  }
  scenarios
}

///|
async fn load_policy_file(path : String) -> @policy.Policy {
  let text = @fs.read_text(path) catch {
    err => {
      println("Error: failed to read policy file '\{path}': \{err}")
      @env.exit(1)
    }
  }
  @loader.parse_policy(text) catch {
    err => {
      println("Error: failed to parse policy file '\{path}': \{err.message()}")
      @env.exit(1)
    }
  }
}

///|
async fn main {
  let config = parse_args()
  let scenarios = load_scenarios_from_dir(config.scenarios_dir)
  let policies : Array[@policy.Policy] = [
    @policy.none_policy(),
    @policy.prompt_only_policy(),
  ]
  for path in config.policy_paths {
    policies.push(load_policy_file(path))
  }
  let reports : Array[@metrics.PolicyReport] = []
  for policy in policies {
    let results = @runner.run_all(policy, scenarios)
    let metrics = @metrics.compute(results)
    reports.push({ policy_name: policy.name, metrics, results, })
  }
  let md_table = @metrics.report_markdown(reports)
  let json_report = @metrics.report_json(reports)
  match config.json_out {
    Some(out_path) =>
      @fs.write_text(out_path, json_report) catch {
        err => {
          println("Error: failed to write JSON report to '\{out_path}': \{err}")
          @env.exit(1)
        }
      }
    None => ()
  }
  match config.format {
    "markdown" => println(md_table)
    "json" => println(json_report)
    _ => {
      println("# MoonReach Evaluation Report\n")
      println(
        "Loaded \{scenarios.length()} scenario(s) from `\{config.scenarios_dir}`.\n",
      )
      println("## Markdown Comparison Table\n")
      println(md_table)
      println("")
      println("## JSON Report\n")
      println(json_report)
    }
  }
}
