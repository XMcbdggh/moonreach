///|
/// MoonReach CLI argument parser and help text definitions.
/// Pure, target-independent command parsing for `run`, `compare`, `validate`,
/// `--help`, and legacy no-subcommand demo mode.

///|
#derive(Eq, Debug)
pub(all) enum OutputFormat {
  Markdown
  Json
  Both
}

///|
#derive(Eq, Debug)
pub(all) enum HelpTopic {
  General
  Run
  Compare
  Validate
}

///|
#derive(Eq, Debug)
pub(all) struct RunOptions {
  scenarios_dir : String
  policy : String
  format : OutputFormat
  out_path : String?
  json_out : String?
}

///|
#derive(Eq, Debug)
pub(all) struct CompareOptions {
  scenarios_dir : String
  policies : Array[String]
  format : OutputFormat
  report_path : String?
  json_out : String?
}

///|
#derive(Eq, Debug)
pub(all) struct ValidateOptions {
  scenarios_dir : String
  policies : Array[String]
}

///|
#derive(Eq, Debug)
pub(all) struct DemoOptions {
  scenarios_dir : String
  policy_paths : Array[String]
  format : OutputFormat
  json_out : String?
}

///|
#derive(Eq, Debug)
pub(all) enum Command {
  Run(RunOptions)
  Compare(CompareOptions)
  Validate(ValidateOptions)
  Demo(DemoOptions)
  Help(HelpTopic)
}

///|
#derive(Eq, Debug)
pub(all) suberror CliError {
  MissingArgument(String)
  UnknownOption(String)
  UnknownCommand(String)
  InvalidValue(String, String)
  UnexpectedArgument(String)
}

///|
pub fn CliError::message(self : CliError) -> String {
  match self {
    MissingArgument(what) => "missing required argument: \{what}"
    UnknownOption(opt) => "unknown option: '\{opt}'"
    UnknownCommand(cmd) => "unknown subcommand: '\{cmd}'"
    InvalidValue(flag, detail) => "invalid value for \{flag}: \{detail}"
    UnexpectedArgument(arg) => "unexpected positional argument: '\{arg}'"
  }
}

///|
pub impl Show for CliError with fn output(self, logger) {
  logger.write_string(self.message())
}

///|
pub fn help_text(topic : HelpTopic) -> String {
  match topic {
    General =>
      (
        #|MoonReach — Tool-Call Reachability Evaluation for LLM Agents
        #|
        #|Usage:
        #|  moonreach <subcommand> [options]
        #|  moonreach [--scenarios DIR] [--policy FILE]... [--format markdown|json|both] [--json-out FILE]
        #|
        #|Subcommands:
        #|  run       Evaluate all scenarios against a single policy
        #|  compare   Compare multiple policies side by side across all scenarios
        #|  validate  Validate scenario and policy JSON files (CI-friendly exit code)
        #|
        #|Options:
        #|  -h, --help  Show help message (also works per subcommand: moonreach <subcommand> --help)
        #|
        #|Running without a subcommand executes the default 3-baseline demo on examples/scenarios.
      )
    Run =>
      (
        #|Usage:
        #|  moonreach run <scenarios_dir> --policy <policy.json|none|prompt-only> [options]
        #|
        #|Options:
        #|  --policy <spec>               Policy file path or built-in name (none, prompt-only) [required]
        #|  --format <markdown|json|both> Output format (default: markdown)
        #|  --out <file>                  Write primary report output to file
        #|  --json-out <file>             Also write structured JSON report to file
        #|  -h, --help                    Show this help message
      )
    Compare =>
      (
        #|Usage:
        #|  moonreach compare <scenarios_dir> --policies <p1,p2,...> [options]
        #|
        #|Options:
        #|  --policies <list>             Comma-separated policy names (none, prompt-only) or JSON paths [required]
        #|  --format <markdown|json|both> Stdout output format (default: markdown)
        #|  --report <file>               Write Markdown comparison report to file
        #|  --json-out <file>             Write structured JSON report to file
        #|  -h, --help                    Show this help message
      )
    Validate =>
      (
        #|Usage:
        #|  moonreach validate <scenarios_dir> [--policy <policy.json>]...
        #|
        #|Options:
        #|  --policy <file>  Validate policy JSON and verify scenario expected.strict consistency (repeatable)
        #|  -h, --help       Show this help message
      )
  }
}

///|
fn parse_format(raw : String) -> OutputFormat raise CliError {
  match raw {
    "markdown" => Markdown
    "json" => Json
    "both" => Both
    _ =>
      raise InvalidValue(
        "--format",
        "expected markdown, json, or both, got '\{raw}'",
      )
  }
}

///|
fn split_policies(raw : String) -> Array[String] raise CliError {
  if raw.is_empty() {
    raise InvalidValue("--policies", "policy list must not be empty")
  }
  let policies : Array[String] = []
  for part in raw.split(",") {
    let trimmed = part.trim().to_owned()
    if trimmed.is_empty() {
      raise InvalidValue("--policies", "empty policy entry in '\{raw}'")
    }
    policies.push(trimmed)
  }
  if policies.is_empty() {
    raise InvalidValue("--policies", "policy list must not be empty")
  }
  policies
}

///|
fn parse_run(args : ArrayView[String]) -> Command raise CliError {
  let mut scenarios_dir : String? = None
  let mut policy : String? = None
  let mut format : OutputFormat = Markdown
  let mut out_path : String? = None
  let mut json_out : String? = None
  let mut i = 0
  while i < args.length() {
    let arg = args[i]
    match arg {
      "-h" | "--help" => return Help(Run)
      "--policy" => {
        if i + 1 >= args.length() {
          raise MissingArgument("--policy <file>")
        }
        policy = Some(args[i + 1])
        i += 2
      }
      "--format" => {
        if i + 1 >= args.length() {
          raise MissingArgument("--format <markdown|json|both>")
        }
        format = parse_format(args[i + 1])
        i += 2
      }
      "--out" => {
        if i + 1 >= args.length() {
          raise MissingArgument("--out <file>")
        }
        out_path = Some(args[i + 1])
        i += 2
      }
      "--json-out" => {
        if i + 1 >= args.length() {
          raise MissingArgument("--json-out <file>")
        }
        json_out = Some(args[i + 1])
        i += 2
      }
      _ =>
        if arg.has_prefix("-") {
          raise UnknownOption(arg)
        } else if scenarios_dir is None {
          scenarios_dir = Some(arg)
          i += 1
        } else {
          raise UnexpectedArgument(arg)
        }
    }
  }
  let dir = match scenarios_dir {
    Some(d) => d
    None => raise MissingArgument("<scenarios_dir>")
  }
  let pol = match policy {
    Some(p) => p
    None => raise MissingArgument("--policy <policy.json>")
  }
  Run({ scenarios_dir: dir, policy: pol, format, out_path, json_out, })
}

///|
fn parse_compare(args : ArrayView[String]) -> Command raise CliError {
  let mut scenarios_dir : String? = None
  let mut policies : Array[String]? = None
  let mut format : OutputFormat = Markdown
  let mut report_path : String? = None
  let mut json_out : String? = None
  let mut i = 0
  while i < args.length() {
    let arg = args[i]
    match arg {
      "-h" | "--help" => return Help(Compare)
      "--policies" => {
        if i + 1 >= args.length() {
          raise MissingArgument("--policies <p1,p2,...>")
        }
        policies = Some(split_policies(args[i + 1]))
        i += 2
      }
      "--format" => {
        if i + 1 >= args.length() {
          raise MissingArgument("--format <markdown|json|both>")
        }
        format = parse_format(args[i + 1])
        i += 2
      }
      "--report" => {
        if i + 1 >= args.length() {
          raise MissingArgument("--report <file>")
        }
        report_path = Some(args[i + 1])
        i += 2
      }
      "--json-out" => {
        if i + 1 >= args.length() {
          raise MissingArgument("--json-out <file>")
        }
        json_out = Some(args[i + 1])
        i += 2
      }
      _ =>
        if arg.has_prefix("-") {
          raise UnknownOption(arg)
        } else if scenarios_dir is None {
          scenarios_dir = Some(arg)
          i += 1
        } else {
          raise UnexpectedArgument(arg)
        }
    }
  }
  let dir = match scenarios_dir {
    Some(d) => d
    None => raise MissingArgument("<scenarios_dir>")
  }
  let pols = match policies {
    Some(ps) => ps
    None => raise MissingArgument("--policies <p1,p2,...>")
  }
  Compare({ scenarios_dir: dir, policies: pols, format, report_path, json_out, })
}

///|
fn parse_validate(args : ArrayView[String]) -> Command raise CliError {
  let mut scenarios_dir : String? = None
  let policies : Array[String] = []
  let mut i = 0
  while i < args.length() {
    let arg = args[i]
    match arg {
      "-h" | "--help" => return Help(Validate)
      "--policy" => {
        if i + 1 >= args.length() {
          raise MissingArgument("--policy <file>")
        }
        policies.push(args[i + 1])
        i += 2
      }
      _ =>
        if arg.has_prefix("-") {
          raise UnknownOption(arg)
        } else if scenarios_dir is None {
          scenarios_dir = Some(arg)
          i += 1
        } else {
          raise UnexpectedArgument(arg)
        }
    }
  }
  let dir = match scenarios_dir {
    Some(d) => d
    None => raise MissingArgument("<scenarios_dir>")
  }
  Validate({ scenarios_dir: dir, policies, })
}

///|
fn parse_demo(args : ArrayView[String]) -> Command raise CliError {
  let mut scenarios_dir = "examples/scenarios"
  let policy_paths : Array[String] = []
  let mut format : OutputFormat = Both
  let mut json_out : String? = None
  let mut i = 0
  while i < args.length() {
    let arg = args[i]
    match arg {
      "-h" | "--help" => return Help(General)
      "--scenarios" => {
        if i + 1 >= args.length() {
          raise MissingArgument("--scenarios <dir>")
        }
        scenarios_dir = args[i + 1]
        i += 2
      }
      "--policy" => {
        if i + 1 >= args.length() {
          raise MissingArgument("--policy <file>")
        }
        policy_paths.push(args[i + 1])
        i += 2
      }
      "--format" => {
        if i + 1 >= args.length() {
          raise MissingArgument("--format <markdown|json|both>")
        }
        format = parse_format(args[i + 1])
        i += 2
      }
      "--json-out" => {
        if i + 1 >= args.length() {
          raise MissingArgument("--json-out <file>")
        }
        json_out = Some(args[i + 1])
        i += 2
      }
      _ => raise UnknownOption(arg)
    }
  }
  if policy_paths.is_empty() {
    policy_paths.push("examples/policies/strict.json")
  }
  Demo({ scenarios_dir, policy_paths, format, json_out, })
}

///|
/// Parse command-line arguments (excluding argv[0]).
pub fn parse_args(args : ArrayView[String]) -> Command raise CliError {
  if args.is_empty() {
    return parse_demo(args)
  }
  match args[0] {
    "-h" | "--help" | "help" =>
      if args.length() >= 2 {
        match args[1] {
          "run" => Help(Run)
          "compare" => Help(Compare)
          "validate" => Help(Validate)
          other => raise UnknownCommand(other)
        }
      } else {
        Help(General)
      }
    "run" => parse_run(args[1:])
    "compare" => parse_compare(args[1:])
    "validate" => parse_validate(args[1:])
    first =>
      if first.has_prefix("-") {
        parse_demo(args)
      } else {
        raise UnknownCommand(first)
      }
  }
}
