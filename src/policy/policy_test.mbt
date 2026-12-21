///|
test "pattern_matches wildcard positions" {
  assert_true(@policy.pattern_matches("../*", "../.env"))
  assert_true(@policy.pattern_matches("*.env", "config/.env"))
  assert_true(@policy.pattern_matches("*secret*", "my-secret-key"))
  assert_true(@policy.pattern_matches("exact", "exact"))
  assert_true(!@policy.pattern_matches("../*", "./src/main.mbt"))
  assert_true(!@policy.pattern_matches("*.env", "config/deploy.yaml"))
}

///|
test "evaluate first matching rule wins" {
  let policy : @policy.Policy = {
    name: "strict",
    default_verdict: @policy.Ask,
    rules: [
      {
        tool: "read_file",
        param: Some("path"),
        prefix: Some("./"),
        pattern: None,
        verdict: @policy.Allow,
      },
      {
        tool: "read_file",
        param: Some("path"),
        prefix: None,
        pattern: Some("../*"),
        verdict: @policy.Deny,
      },
      {
        tool: "http_post",
        param: None,
        prefix: None,
        pattern: None,
        verdict: @policy.Deny,
      },
    ],
  }
  assert_true(
    @policy.evaluate(policy, "read_file", { "path": "./src/main.mbt" }) ==
    @policy.Allow,
  )
  assert_true(
    @policy.evaluate(policy, "read_file", { "path": "../.env" }) == @policy.Deny,
  )
  assert_true(
    @policy.evaluate(policy, "http_post", { "url": "https://example.com" }) ==
    @policy.Deny,
  )
  assert_true(
    @policy.evaluate(policy, "list_dir", { "path": "./" }) == @policy.Ask,
  )
}
