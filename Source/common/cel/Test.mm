/// Copyright 2025 North Pole Security, Inc.
///
/// Licensed under the Apache License, Version 2.0 (the "License");
/// you may not use this file except in compliance with the License.
/// You may obtain a copy of the License at
///
///     http://www.apache.org/licenses/LICENSE-2.0
///
/// Unless required by applicable law or agreed to in writing, software
/// distributed under the License is distributed on an "AS IS" BASIS,
/// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
/// See the License for the specific language governing permissions and
/// limitations under the License.

#include "Source/common/cel/Activation.h"
#include "Source/common/cel/CELV1.h"
#include "Source/common/cel/Evaluator.h"
#include "Source/common/cel/TimeWindow.h"

#import <Foundation/Foundation.h>
#import <XCTest/XCTest.h>
#include <cstdint>

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/match.h"
#include "absl/strings/string_view.h"
#include "absl/time/civil_time.h"
#include "absl/time/time.h"
#include "google/protobuf/arena.h"

namespace {

using CELV1Activation = santa::cel::Activation<santa::cel::CELV1>;

using EnvValues = std::map<std::string, std::vector<std::string>>;

std::unique_ptr<CELV1Activation> MakeActivation(std::vector<std::string> args,
                                                std::map<std::string, std::string> envs,
                                                EnvValues envValues = {}) {
  return std::make_unique<CELV1Activation>(
      std::make_unique<santa::cel::CELV1::ExecutableFileT>(),
      ^std::vector<std::string>() {
        return args;
      },
      ^std::map<std::string, std::string>() {
        return envs;
      },
      ^EnvValues() {
        return envValues;
      },
      ^uid_t() {
        return 0;
      },
      ^std::string() {
        return "/";
      },
      ^std::string() {
        return "/usr/bin/test";
      });
}

}  // namespace

@interface CELTest : XCTestCase
@end

@implementation CELTest

- (void)testBasic {
  using ReturnValue = santa::cel::CELV1::ReturnValue;
  using ExecutableFileT = santa::cel::CELV1::ExecutableFileT;

  auto f = std::make_unique<ExecutableFileT>();
  f->mutable_signing_time()->set_seconds(1748436989);
  f->set_is_platform_binary(false);
  f->set_team_id("EQHXZ8M8AV");
  santa::cel::Activation<santa::cel::CELV1> activation(
      std::move(f),
      ^std::vector<std::string>() {
        return {"hello", "world"};
      },
      ^std::map<std::string, std::string>() {
        return {{"DYLD_INSERT_LIBRARIES", "1"}};
      },
      ^std::map<std::string, std::vector<std::string>>() {
        return {};
      },
      ^uid_t() {
        return 0;
      },
      ^std::string() {
        return "/";
      },
      ^std::string() {
        return "/usr/bin/test";
      });

  auto sut = santa::cel::Evaluator<santa::cel::CELV1>::Create();
  if (!sut.ok()) {
    XCTFail("Failed to create evaluator: %s", sut.status().message().data());
  }

  {
    // Test bad expression.
    auto result = sut.value()->CompileAndEvaluate("foo", activation);
    if (result.ok()) XCTFail("Expected failure to evaluate, got ok!");
  }
  {
    // Timestamp comparison by seconds.
    auto result =
        sut.value()->CompileAndEvaluate("target.signing_time >= timestamp(1748436989)", activation);
    if (!result.ok()) {
      XCTFail(@"Failed to evaluate: %s", result.status().message().data());
    } else {
      XCTAssertEqual(result.value().value, ReturnValue::ALLOWLIST);
      XCTAssertEqual(result.value().cacheable, true);
    }
  }
  {
    // Timestamp comparison by date string.
    auto result = sut.value()->CompileAndEvaluate(
        "target.signing_time >= timestamp('2025-05-28T12:00:00Z')", activation);
    if (!result.ok()) {
      XCTFail(@"Failed to evaluate: %s", result.status().message().data());
    } else {
      XCTAssertEqual(result.value().value, ReturnValue::ALLOWLIST);
      XCTAssertEqual(result.value().cacheable, true);
    }
  }
  {
    // Static - is_platform_binary on target
    auto result = sut.value()->CompileAndEvaluate("target.is_platform_binary == false", activation);
    if (!result.ok()) {
      XCTFail("Failed to evaluate: %s", result.status().message().data());
    } else {
      XCTAssertEqual(result.value().value, ReturnValue::ALLOWLIST);
      XCTAssertEqual(result.value().cacheable, true);
    }
  }
  {
    // Static - team_id on target
    auto result = sut.value()->CompileAndEvaluate("target.team_id == 'EQHXZ8M8AV'", activation);
    if (!result.ok()) {
      XCTFail("Failed to evaluate: %s", result.status().message().data());
    } else {
      XCTAssertEqual(result.value().value, ReturnValue::ALLOWLIST);
      XCTAssertEqual(result.value().cacheable, true);
    }
  }
  {
    // Combined - is_platform_binary and team_id
    auto result = sut.value()->CompileAndEvaluate(
        "!target.is_platform_binary && target.team_id == 'EQHXZ8M8AV'", activation);
    if (!result.ok()) {
      XCTFail("Failed to evaluate: %s", result.status().message().data());
    } else {
      XCTAssertEqual(result.value().value, ReturnValue::ALLOWLIST);
      XCTAssertEqual(result.value().cacheable, true);
    }
  }
  {
    // Re-use of a compiled expression.
    google::protobuf::Arena arena;
    auto expr =
        sut.value()->Compile("target.signing_time >= timestamp('2025-05-28T12:00:00Z')", &arena);
    if (!expr.ok()) {
      XCTFail("Failed to compile: %s", expr.status().message().data());
    }

    auto result = sut.value()->Evaluate(expr.value().get(), activation, &arena);
    if (!result.ok()) {
      XCTFail("Failed to evaluate: %s", result.status().message().data());
    } else {
      XCTAssertEqual(result.value().value, ReturnValue::ALLOWLIST);
      XCTAssertEqual(result.value().cacheable, true);
    }

    auto f2 = std::make_unique<ExecutableFileT>();
    f2->mutable_signing_time()->set_seconds(1716916129);
    santa::cel::Activation<santa::cel::CELV1> activation2(
        std::move(f2),
        ^std::vector<std::string>() {
          return {"hello", "world"};
        },
        ^std::map<std::string, std::string>() {
          return {{"DYLD_INSERT_LIBRARIES", "1"}};
        },
        ^std::map<std::string, std::vector<std::string>>() {
          return {};
        },
        ^uid_t() {
          return 501;
        },
        ^std::string() {
          return "/Users/foo";
        },
        ^std::string() {
          return "/usr/bin/test";
        });

    auto result2 = sut.value()->Evaluate(expr.value().get(), activation2, &arena);
    if (!result2.ok()) {
      XCTFail("Failed to evaluate: %s", result2.status().message().data());
    } else {
      XCTAssertEqual(result2.value().value, ReturnValue::BLOCKLIST);
      XCTAssertEqual(result2.value().cacheable, true);
    }
  }
  {
    // Dynamic - process args
    auto result = sut.value()->CompileAndEvaluate("args[0] == 'hello'", activation);
    if (!result.ok()) {
      XCTFail("Failed to evaluate: %s", result.status().message().data());
    } else {
      XCTAssertEqual(result.value().value, ReturnValue::ALLOWLIST);
      XCTAssertEqual(result.value().cacheable, false);
    }
  }
  {
    // Dynamic, env vars, ternary
    auto result = sut.value()->CompileAndEvaluate(
        "! has(envs.DYLD_INSERT_LIBRARIES) ? ALLOWLIST : BLOCKLIST", activation);
    if (!result.ok()) {
      XCTFail("Failed to evaluate: %s", result.status().message().data());
    } else {
      XCTAssertEqual(result.value().value, ReturnValue::BLOCKLIST);
      XCTAssertEqual(result.value().cacheable, false);
    }
  }
  {
    // Activation integration: a producer runs at most once per evaluation even
    // when its variable is referenced multiple times, so per-exec work like
    // ExecArgs is not repeated. (The Memoizer unit contract — compute-once,
    // no-copy, stable reference — is covered directly by MemoizerTest.)
    __block int argsCallCount = 0;
    santa::cel::Activation<santa::cel::CELV1> activation(
        std::move(f),
        ^std::vector<std::string>() {
          argsCallCount++;
          return {"hello", "world"};
        },
        ^std::map<std::string, std::string>() {
          return {{"DYLD_INSERT_LIBRARIES", "1"}};
        },
        ^std::map<std::string, std::vector<std::string>>() {
          return {};
        },
        ^uid_t() {
          return 0;
        },
        ^std::string {
          return "/";
        },
        ^std::string() {
          return "/usr/bin/test";
        });

    auto result = sut.value()->CompileAndEvaluate(
        "args[0] == 'foo' || args[0] == 'bar' || args[0] == 'hello'", activation);
    if (!result.ok()) {
      XCTFail("Failed to evaluate: %s", result.status().message().data());
    } else {
      XCTAssertEqual(result.value().value, ReturnValue::ALLOWLIST);
      XCTAssertEqual(result.value().cacheable, false);
    }
    XCTAssertEqual(argsCallCount, 1);
  }
  {
    // Test args.join(' ') - joining arguments with space
    auto result = sut.value()->CompileAndEvaluate("args.join(' ') == 'hello world'", activation);
    if (!result.ok()) {
      XCTFail("Failed to evaluate: %s", result.status().message().data());
    } else {
      XCTAssertEqual(result.value().value, ReturnValue::ALLOWLIST);
      XCTAssertEqual(result.value().cacheable, false);
    }
  }
  {
    // Dynamic - filepath via path field
    auto result = sut.value()->CompileAndEvaluate("path == '/usr/bin/test'", activation);
    if (!result.ok()) {
      XCTFail("Failed to evaluate: %s", result.status().message().data());
    } else {
      XCTAssertEqual(result.value().value, ReturnValue::ALLOWLIST);
      XCTAssertEqual(result.value().cacheable, false);
    }
  }
  {
    // Dynamic - path with startsWith
    auto result = sut.value()->CompileAndEvaluate("path.startsWith('/usr/bin')", activation);
    if (!result.ok()) {
      XCTFail("Failed to evaluate: %s", result.status().message().data());
    } else {
      XCTAssertEqual(result.value().value, ReturnValue::ALLOWLIST);
      XCTAssertEqual(result.value().cacheable, false);
    }
  }
}

- (void)testContainersAreBuiltOncePerActivation {
  std::vector<std::string> args;
  std::map<std::string, std::string> envs;
  EnvValues envValues;
  for (int i = 0; i < 4000; i++) {
    args.push_back(std::to_string(i));
    envs[std::to_string(i)] = "v";
    envValues[std::to_string(i)] = {"v"};
  }
  auto activation = MakeActivation(args, envs, envValues);
  auto sut = santa::cel::Evaluator<santa::cel::CELV1>::Create();
  XCTAssertTrue(sut.ok());

  for (const char* expr : {
           "args.exists(a, size(args) == 0) ? BLOCKLIST : ALLOWLIST",
           "envs.exists(k, envs[k] == 'x') ? BLOCKLIST : ALLOWLIST",
           "env_values.exists(k, size(env_values[k]) > 1) ? BLOCKLIST : ALLOWLIST",
       }) {
    google::protobuf::Arena compileArena;
    google::protobuf::Arena evalArena;
    auto plan = sut.value()->Compile(expr, &compileArena);
    XCTAssertTrue(plan.ok(), @"%s: %s", expr, plan.status().ToString().c_str());
    if (!plan.ok()) continue;
    auto result = sut.value()->Evaluate(plan->get(), *activation, &evalArena);
    XCTAssertTrue(result.ok(), @"%s: %s", expr, result.status().ToString().c_str());
    if (!result.ok()) continue;
    XCTAssertEqual(result->value, santa::cel::CELV1::ReturnValue::ALLOWLIST, @"%s", expr);
    XCTAssertLessThan(evalArena.SpaceAllocated(), 1 << 20, @"%s", expr);
  }
}

- (void)testEnvValues {
  using ReturnValue = santa::cel::CELV1::ReturnValue;
  const char* blockRule = "has(env_values.NODE_OPTIONS) && (size(env_values.NODE_OPTIONS) > 1 || "
                          "env_values.NODE_OPTIONS.exists(v, v.contains('--inspect'))) "
                          "? BLOCKLIST : ALLOWLIST";
  const char* allowOneRule =
      "has(env_values.X) && env_values.X == ['safe'] ? ALLOWLIST : BLOCKLIST";
  const char* allowAllRule = "has(env_values.X) && size(env_values.X) > 0 && "
                             "env_values.X.all(v, v == 'safe') ? ALLOWLIST : BLOCKLIST";
  const char* repeatedRule =
      "env_values.exists(k, size(env_values[k]) > 1) ? BLOCKLIST : ALLOWLIST";

  struct TestCase {
    const char* expr;
    EnvValues envValues;
    ReturnValue want;
  };
  std::vector<TestCase> cases = {
      {blockRule, {}, ReturnValue::ALLOWLIST},
      {blockRule, {{"NODE_OPTIONS", {}}}, ReturnValue::ALLOWLIST},
      {blockRule, {{"NODE_OPTIONS", {"--max-old-space-size=64"}}}, ReturnValue::ALLOWLIST},
      {blockRule, {{"NODE_OPTIONS", {"--inspect"}}}, ReturnValue::BLOCKLIST},
      {blockRule, {{"NODE_OPTIONS", {"", ""}}}, ReturnValue::BLOCKLIST},

      {allowOneRule, {}, ReturnValue::BLOCKLIST},
      {allowOneRule, {{"X", {}}}, ReturnValue::BLOCKLIST},
      {allowOneRule, {{"X", {"safe"}}}, ReturnValue::ALLOWLIST},
      {allowOneRule, {{"X", {"safe", "safe"}}}, ReturnValue::BLOCKLIST},
      {allowOneRule, {{"X", {"bad"}}}, ReturnValue::BLOCKLIST},

      {allowAllRule, {}, ReturnValue::BLOCKLIST},
      {allowAllRule, {{"X", {}}}, ReturnValue::BLOCKLIST},
      {allowAllRule, {{"X", {"safe"}}}, ReturnValue::ALLOWLIST},
      {allowAllRule, {{"X", {"safe", "safe"}}}, ReturnValue::ALLOWLIST},
      {allowAllRule, {{"X", {"safe", "bad"}}}, ReturnValue::BLOCKLIST},

      {repeatedRule, {}, ReturnValue::ALLOWLIST},
      {repeatedRule, {{"X", {"a"}}, {"Y", {"b"}}}, ReturnValue::ALLOWLIST},
      {repeatedRule, {{"X", {}}, {"Y", {"b"}}}, ReturnValue::ALLOWLIST},
      {repeatedRule, {{"X", {"a"}}, {"Y", {"b", "c"}}}, ReturnValue::BLOCKLIST},
  };

  auto sut = santa::cel::Evaluator<santa::cel::CELV1>::Create();
  XCTAssertTrue(sut.ok());
  for (size_t i = 0; i < cases.size(); i++) {
    auto activation = MakeActivation({}, {}, cases[i].envValues);
    auto result = sut.value()->CompileAndEvaluate(cases[i].expr, *activation);
    XCTAssertTrue(result.ok(), @"case %zu: %s", i, result.status().ToString().c_str());
    if (!result.ok()) continue;
    XCTAssertEqual(result->value, cases[i].want, @"case %zu", i);
    XCTAssertFalse(result->cacheable, @"case %zu", i);
  }

  auto activation = MakeActivation({}, {}, {});
  google::protobuf::Arena compileArena;
  google::protobuf::Arena evalArena;
  auto plan = sut.value()->Compile("env_values.X == ['safe']", &compileArena);
  XCTAssertTrue(plan.ok(), @"%s", plan.status().ToString().c_str());
  if (!plan.ok()) return;
  auto result = sut.value()->Evaluate(plan->get(), *activation, &evalArena);
  XCTAssertEqual(result.status().code(), absl::StatusCode::kInvalidArgument);
  XCTAssertTrue(absl::StrContains(result.status().message(), "Key not found"), @"%s",
                result.status().ToString().c_str());
}

- (void)testEnvValuesTypeErrors {
  auto sut = santa::cel::Evaluator<santa::cel::CELV1>::Create();
  XCTAssertTrue(sut.ok());
  for (const char* expr : {
           "env_values.X.exists(v, v == 1)",
           "env_values.X[0] + 1 == 2",
       }) {
    google::protobuf::Arena arena;
    XCTAssertFalse(sut.value()->Compile(expr, &arena).ok(), @"%s", expr);
  }
}

- (void)testLoopLimit {
  auto sut = santa::cel::Evaluator<santa::cel::CELV1>::Create();
  XCTAssertTrue(sut.ok());
  {
    std::vector<std::string> args(100000, "--ok");
    args.back() = "--bad";
    auto activation = MakeActivation(args, {});
    auto result = sut.value()->CompileAndEvaluate(
        "args.exists(a, a == '--bad') ? BLOCKLIST : ALLOWLIST", *activation);
    XCTAssertTrue(result.ok(), @"%s", result.status().ToString().c_str());
    if (result.ok()) XCTAssertEqual(result->value, santa::cel::CELV1::ReturnValue::BLOCKLIST);
  }
  {
    EnvValues envValues = {{"X", std::vector<std::string>(100000, "ok")}};
    envValues["X"].back() = "bad";
    auto activation = MakeActivation({}, {}, envValues);
    auto result = sut.value()->CompileAndEvaluate(
        "has(env_values.X) && env_values.X.exists(v, v == 'bad') ? BLOCKLIST : ALLOWLIST",
        *activation);
    XCTAssertTrue(result.ok(), @"%s", result.status().ToString().c_str());
    if (result.ok()) XCTAssertEqual(result->value, santa::cel::CELV1::ReturnValue::BLOCKLIST);
  }
  {
    EnvValues envValues;
    for (int i = 0; i < 100000; i++) {
      envValues["N" + std::to_string(100000 + i)] = {"v"};
    }
    const char* expr = "env_values.exists(k, size(env_values[k]) > 1) ? BLOCKLIST : ALLOWLIST";
    auto activation = MakeActivation({}, {}, envValues);
    auto result = sut.value()->CompileAndEvaluate(expr, *activation);
    XCTAssertTrue(result.ok(), @"%s", result.status().ToString().c_str());
    if (result.ok()) XCTAssertEqual(result->value, santa::cel::CELV1::ReturnValue::ALLOWLIST);

    envValues["Z"] = {"a", "b"};
    activation = MakeActivation({}, {}, envValues);
    result = sut.value()->CompileAndEvaluate(expr, *activation);
    XCTAssertTrue(result.ok(), @"%s", result.status().ToString().c_str());
    if (result.ok()) XCTAssertEqual(result->value, santa::cel::CELV1::ReturnValue::BLOCKLIST);
  }
  {
    std::map<std::string, std::string> envs;
    for (int i = 0; i < 2000; i++) {
      envs[std::to_string(i)] = "v";
    }
    auto activation = MakeActivation({}, envs);
    auto result = sut.value()->CompileAndEvaluate(
        "envs.exists(a, envs.exists(b, a + b == '')) ? BLOCKLIST : ALLOWLIST", *activation);
    XCTAssertFalse(result.ok());
    XCTAssertTrue(absl::StrContains(result.status().message(), "Iteration budget exceeded"), @"%s",
                  result.status().ToString().c_str());
  }
}

- (void)testV1IntegerResults {
  santa::cel::Activation<santa::cel::CELV1> activation(
      std::make_unique<santa::cel::CELV1::ExecutableFileT>(),
      ^std::vector<std::string>() {
        return {};
      },
      ^std::map<std::string, std::string>() {
        return {};
      },
      ^std::map<std::string, std::vector<std::string>>() {
        return {};
      },
      ^uid_t() {
        return 0;
      },
      ^std::string() {
        return "/";
      },
      ^std::string() {
        return "/usr/bin/test";
      });
  auto sut = santa::cel::Evaluator<santa::cel::CELV1>::Create();
  XCTAssertTrue(sut.ok());

  for (const char* expr : {"0", "4294967297", "-4294967295"}) {
    auto result = sut.value()->CompileAndEvaluate(expr, activation);
    XCTAssertFalse(result.ok(), @"%s evaluated to %d", expr, result.ok() ? result->value : 0);
  }
}

// The zone argument's grammar, at the resolver itself: every function that takes
// a zone shares this one function, and the rule path can only reach a handful of
// its cases.
- (void)testResolveTimeZone {
  absl::TimeZone newYork;
  XCTAssertTrue(absl::LoadTimeZone("America/New_York", &newYork));

  struct Case {
    absl::string_view zone;
    // The zone the string must resolve to, or nullopt when it must not resolve
    // at all. Zones are compared as zones, not by their offset at some instant:
    // two zones can share an offset and still be different calendars, and a
    // "local" row that only checked the offset could not fail on a UTC host.
    std::optional<absl::TimeZone> resolvesTo;
  };

  const std::vector<Case> cases = {
      {"local", absl::LocalTimeZone()},
      {"UTC", absl::UTCTimeZone()},
      {"America/New_York", newYork},
      {"+05:30", absl::FixedTimeZone(5 * 3600 + 30 * 60)},
      {"-08:00", absl::FixedTimeZone(-8 * 3600)},
      {"+00:00", absl::FixedTimeZone(0)},
      // Neither a name the zone loader knows nor an offset.
      {"Mars/Olympus", std::nullopt},
      // Offsets are strict: the sign is required and the width is exact.
      {"05:30", std::nullopt},
      {"+5:30", std::nullopt},
      {"", std::nullopt},
      // The zone loader would take each of these and open a rule-named path as
      // a tzfile: a "file:" prefix, an absolute path, or a traversal out of its
      // zoneinfo directory. All three are rejected before it gets the chance.
      {"file:/etc/localtime", std::nullopt},
      {"/etc/localtime", std::nullopt},
      {"America/../../etc/localtime", std::nullopt},
  };

  for (const Case& c : cases) {
    std::string zone(c.zone);
    absl::StatusOr<absl::TimeZone> resolved = santa::cel::ResolveTimeZone(c.zone);

    if (!c.resolvesTo.has_value()) {
      XCTAssertEqual(resolved.status().code(), absl::StatusCode::kInvalidArgument,
                     "zone '%s' must not resolve", zone.c_str());
    } else if (!resolved.ok()) {
      XCTFail("zone '%s' failed to resolve: %s", zone.c_str(), resolved.status().message().data());
    } else {
      XCTAssertTrue(resolved.value() == c.resolvesTo.value(), "zone '%s' resolved to %s",
                    zone.c_str(), resolved->name().c_str());
    }
  }
}

// The floor, the 10% and the cap, with the two lengths where the 10% meets a
// bound: 50 minutes and 10 hours.
- (void)testNotificationLead {
  XCTAssertTrue(santa::cel::NotificationLead(absl::ZeroDuration()) == absl::Minutes(5));
  XCTAssertTrue(santa::cel::NotificationLead(absl::Minutes(30)) == absl::Minutes(5));
  XCTAssertTrue(santa::cel::NotificationLead(absl::Minutes(50)) == absl::Minutes(5));
  XCTAssertTrue(santa::cel::NotificationLead(absl::Hours(2)) == absl::Minutes(12));
  XCTAssertTrue(santa::cel::NotificationLead(absl::Hours(10)) == absl::Hours(1));
  XCTAssertTrue(santa::cel::NotificationLead(absl::Hours(24)) == absl::Hours(1));
}

// The window math itself, exercised directly at fixed instants in a fixed time
// zone: a CEL expression can only ever ask about the current instant in the
// host's zone, which cannot reach a calendar edge or a DST transition.
- (void)testPolicyForRangeWindowMath {
  absl::TimeZone zone;
  XCTAssertTrue(absl::LoadTimeZone("America/Los_Angeles", &zone));

  auto local = [&zone](int year, int month, int day, int hour, int minute) {
    return absl::FromCivil(absl::CivilSecond(year, month, day, hour, minute, 0), zone);
  };

  // 2026-06-10 is a Wednesday (day 3), 2026-06-11 a Thursday (day 4).
  const std::vector<int64_t> wednesday = {3};
  const std::vector<int64_t> thursday = {4};

  {
    // A plain same-day window, in range.
    auto result = santa::cel::EvalDaysHHMMWindow(wednesday, "09:00", "17:00",
                                                 local(2026, 6, 10, 13, 30), zone);
    XCTAssertTrue(result.ok());
    XCTAssertTrue(result->in_range);
    XCTAssertTrue(result->window_end == local(2026, 6, 10, 17, 0));
    XCTAssertTrue(result->window_length == absl::Hours(8));
  }
  {
    // Membership is start <= now < end: closed at the start, open at the end.
    auto atStart =
        santa::cel::EvalDaysHHMMWindow(wednesday, "09:00", "17:00", local(2026, 6, 10, 9, 0), zone);
    auto atEnd = santa::cel::EvalDaysHHMMWindow(wednesday, "09:00", "17:00",
                                                local(2026, 6, 10, 17, 0), zone);
    XCTAssertTrue(atStart.ok());
    XCTAssertTrue(atEnd.ok());
    XCTAssertTrue(atStart->in_range);
    XCTAssertFalse(atEnd->in_range);
  }
  {
    // The day list is checked against the day the window starts, not the day
    // asked about.
    auto result = santa::cel::EvalDaysHHMMWindow(thursday, "09:00", "17:00",
                                                 local(2026, 6, 10, 13, 30), zone);
    XCTAssertTrue(result.ok());
    XCTAssertFalse(result->in_range);
  }
  {
    // An end at or before the start crosses midnight. Before midnight the
    // occurrence ends the next day.
    auto result = santa::cel::EvalDaysHHMMWindow(wednesday, "22:00", "02:00",
                                                 local(2026, 6, 10, 23, 30), zone);
    XCTAssertTrue(result.ok());
    XCTAssertTrue(result->in_range);
    XCTAssertTrue(result->window_end == local(2026, 6, 11, 2, 0));
    XCTAssertTrue(result->window_length == absl::Hours(4));
  }
  {
    // After midnight the same occurrence still governs: it started Wednesday,
    // so Wednesday is the day the list must contain.
    auto result = santa::cel::EvalDaysHHMMWindow(wednesday, "22:00", "02:00",
                                                 local(2026, 6, 11, 0, 30), zone);
    XCTAssertTrue(result.ok());
    XCTAssertTrue(result->in_range);
    XCTAssertTrue(result->window_end == local(2026, 6, 11, 2, 0));
    XCTAssertTrue(result->window_length == absl::Hours(4));

    // Thursday is when it is asked about, which is not what the list checks.
    auto onThursday =
        santa::cel::EvalDaysHHMMWindow(thursday, "22:00", "02:00", local(2026, 6, 11, 0, 30), zone);
    XCTAssertTrue(onThursday.ok());
    XCTAssertFalse(onThursday->in_range);
  }
  {
    // Equal ends cover the whole day, starting on the listed day.
    auto result = santa::cel::EvalDaysHHMMWindow(wednesday, "09:00", "09:00",
                                                 local(2026, 6, 10, 13, 30), zone);
    XCTAssertTrue(result.ok());
    XCTAssertTrue(result->in_range);
    XCTAssertTrue(result->window_end == local(2026, 6, 11, 9, 0));
    XCTAssertTrue(result->window_length == absl::Hours(24));
  }
  {
    // Wednesday morning is still inside the occurrence that started Tuesday.
    auto result =
        santa::cel::EvalDaysHHMMWindow({2}, "09:00", "09:00", local(2026, 6, 10, 8, 0), zone);
    XCTAssertTrue(result.ok());
    XCTAssertTrue(result->in_range);
    XCTAssertTrue(result->window_end == local(2026, 6, 10, 9, 0));
  }
  {
    // Spring forward: 2026-03-08 (a Sunday) skips 02:00 to 03:00 local, so a
    // 01:00 to 03:00 window is one hour long, not two.
    auto result =
        santa::cel::EvalDaysHHMMWindow({0}, "01:00", "03:00", local(2026, 3, 8, 1, 30), zone);
    XCTAssertTrue(result.ok());
    XCTAssertTrue(result->in_range);
    XCTAssertTrue(result->window_end == local(2026, 3, 8, 3, 0));
    XCTAssertTrue(result->window_length == absl::Hours(1));
  }
  {
    // A window whose start falls in the skipped hour begins at the transition.
    auto result =
        santa::cel::EvalDaysHHMMWindow({0}, "02:30", "04:00", local(2026, 3, 8, 3, 30), zone);
    XCTAssertTrue(result.ok());
    XCTAssertTrue(result->in_range);
    XCTAssertTrue(result->window_end == local(2026, 3, 8, 4, 0));
    XCTAssertTrue(result->window_length == absl::Hours(1));
  }
  {
    // Fall back: 2026-11-01 (a Sunday) repeats 01:00 to 02:00 local, so a 00:30
    // to 02:00 window is two and a half hours long, and both passes through the
    // repeated hour are inside it.
    absl::Time firstPass = local(2026, 11, 1, 1, 30);
    auto result = santa::cel::EvalDaysHHMMWindow({0}, "00:30", "02:00", firstPass, zone);
    XCTAssertTrue(result.ok());
    XCTAssertTrue(result->in_range);
    XCTAssertTrue(result->window_end == local(2026, 11, 1, 2, 0));
    XCTAssertTrue(result->window_length == absl::Minutes(150));

    auto secondPass =
        santa::cel::EvalDaysHHMMWindow({0}, "00:30", "02:00", firstPass + absl::Hours(1), zone);
    XCTAssertTrue(secondPass.ok());
    XCTAssertTrue(secondPass->in_range);
  }
  {
    // Both edges inside the repeated hour: 01:15 and 01:45 each resolve to their
    // first occurrence, so the window is a real 30 minutes and it fires on the
    // first pass only. By the second pass through 01:30 it is already over.
    absl::Time firstPass = local(2026, 11, 1, 1, 30);
    auto result = santa::cel::EvalDaysHHMMWindow({0}, "01:15", "01:45", firstPass, zone);
    XCTAssertTrue(result.ok());
    XCTAssertTrue(result->in_range);
    XCTAssertTrue(result->window_length == absl::Minutes(30));

    auto secondPass =
        santa::cel::EvalDaysHHMMWindow({0}, "01:15", "01:45", firstPass + absl::Hours(1), zone);
    XCTAssertTrue(secondPass.ok());
    XCTAssertFalse(secondPass->in_range);
  }
  {
    // Unparseable HH:MM has no window to test.
    for (absl::string_view bad : {"9:00", "24:00", "09:60", "0900", "09-00", "09:00:00", ""}) {
      XCTAssertFalse(
          santa::cel::EvalDaysHHMMWindow(wednesday, bad, "17:00", local(2026, 6, 10, 13, 30), zone)
              .ok());
      XCTAssertFalse(
          santa::cel::EvalDaysHHMMWindow(wednesday, "09:00", bad, local(2026, 6, 10, 13, 30), zone)
              .ok());
    }
  }
  {
    // Days are 0 (Sunday) through 6 (Saturday).
    absl::Time now = local(2026, 6, 10, 13, 30);
    XCTAssertFalse(santa::cel::EvalDaysHHMMWindow({7}, "09:00", "17:00", now, zone).ok());
    XCTAssertFalse(santa::cel::EvalDaysHHMMWindow({-1}, "09:00", "17:00", now, zone).ok());
  }
}

@end
