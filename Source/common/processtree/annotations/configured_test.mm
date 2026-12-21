/// Copyright 2026 North Pole Security, Inc.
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

#include "Source/common/processtree/annotations/configured.h"
#import <XCTest/XCTest.h>

#include <tuple>
#include <vector>

#include "Source/common/processtree/annotations/cel.h"
#include "Source/common/processtree/process_tree_test_helpers.h"
#include "absl/container/flat_hash_map.h"

using namespace santa::santad::process_tree;

static_assert(santa::IsKnownProcessAnnotatorIdentityKind(1));
static_assert(!santa::IsKnownProcessAnnotatorIdentityKind(4));
static_assert(!santa::IsKnownProcessAnnotatorIdentityKind(-1));
static_assert(!santa::IsKnownProcessAnnotatorIdentityKind((1LL << 32) | 1));
namespace {
struct Tree {
  std::shared_ptr<ProcessTreeTestPeer> tree;
  std::shared_ptr<std::vector<ProcessAnnotationRule>> rules;
  uint64_t time = 1;
  Tree() {
    std::vector<std::unique_ptr<Annotator>> annotators;
    annotators.push_back(std::make_unique<ConfiguredAnnotator>());
    tree = std::make_shared<ProcessTreeTestPeer>(std::move(annotators));
    tree->InsertInit();
    rules = std::make_shared<std::vector<ProcessAnnotationRule>>();
    rules->push_back({.name = "session:{id}",
                      .identities = {{ProcessAnnotationRule::Kind::kSigningID, "TEAM:agent"}},
                      .pid_env = "AGENT_PID",
                      .decorators = {{"id", "SESSION"}}});
  }
  Pid Fork(Pid parent, pid_t pid) {
    Pid child{pid, time++};
    tree->HandleFork(time++, *tree->Get(parent), child);
    return child;
  }
  Pid Exec(Pid previous, Program program = {}) {
    Pid next{previous.pid, time++};
    program.annotation_rules = rules;
    tree->HandleExec(time++, **tree->Get(previous), next, std::move(program), {});
    return next;
  }
  Pid Agent(Pid parent = {1, 1}, pid_t pid = 2, std::string team = "TEAM") {
    return Exec(Fork(parent, pid), {.executable = "/agent",
                                    .code_signing = CodeSigningInfo{.signing_id = "agent",
                                                                    .team_id = std::move(team)}});
  }
  // A process that started before the annotator list was stored.
  Pid Running(Pid parent, pid_t pid, Program program) {
    Pid next{pid, time++};
    tree->HandleExec(time++, **tree->Get(Fork(parent, pid)), next, std::move(program), {});
    return next;
  }
  Pid Child(Pid parent, pid_t pid, std::string session, std::string agent) {
    return Exec(Fork(parent, pid), {.executable = "/child",
                                    .environment = {{"SESSION", session}},
                                    .agent_pids = {{"AGENT_PID", agent}}});
  }
};
}  // namespace
@interface ConfiguredAnnotatorTest : XCTestCase
@end
@implementation ConfiguredAnnotatorTest
- (void)testAgentIdentityAndPIDSelectDescendants {
  Tree t;
  auto agent = t.Agent();
  XCTAssertFalse(t.tree->HasAnnotation(agent, "session:outer"));
  auto child = t.Child(agent, 3, "outer", "2");
  XCTAssertTrue(t.tree->HasAnnotation(child, "session:outer"));
  XCTAssertTrue(t.tree->HasAnnotation(t.Exec(t.Fork(child, 4)), "session:outer"));
  XCTAssertTrue((*t.tree->Get(child))->program_->agent_pids.empty());
  auto wrong_pid = t.Child(agent, 5, "wrong", "99");
  XCTAssertFalse(t.tree->HasAnnotation(wrong_pid, "session:wrong"));
  auto wrong_team = t.Agent({1, 1}, 6, "OTHER");
  XCTAssertFalse(t.tree->HasAnnotation(t.Child(wrong_team, 7, "wrong", "6"), "session:wrong"));
}
- (void)testNestedAgentsReplaceOnlyTheirOwnName {
  Tree t;
  t.rules->push_back({.name = "second:{id}",
                      .identities = {{ProcessAnnotationRule::Kind::kPath, "/second"}},
                      .decorators = {{"id", "SECOND"}}});
  auto outer = t.Child(t.Agent(), 3, "outer", "2");
  auto inner = t.Agent(outer, 4);
  auto child = t.Child(inner, 5, "inner", "4");
  XCTAssertTrue(t.tree->HasAnnotation(child, "session:inner"));
  XCTAssertFalse(t.tree->HasAnnotation(child, "session:outer"));
  XCTAssertTrue(t.tree->HasAnnotation(outer, "session:outer"));
  auto wrong_pid = t.Child(inner, 6, "bad", "2");
  XCTAssertTrue(t.tree->HasAnnotation(wrong_pid, "session:outer"));
  XCTAssertFalse(t.tree->HasAnnotation(wrong_pid, "session:bad"));
  auto second = t.Exec(t.Fork(child, 7), {.executable = "/second"});
  auto both = t.Exec(t.Fork(second, 8), {.environment = {{"SECOND", "nested"}}});
  XCTAssertTrue(t.tree->HasAnnotation(both, "session:inner"));
  XCTAssertTrue(t.tree->HasAnnotation(both, "second:nested"));
  auto proto = t.tree->ExportAnnotations(both);
  XCTAssertTrue(proto.has_value());
  XCTAssertEqual(proto->cel_size(), 2);
  XCTAssertTrue(proto->cel(0) == "second:nested");
  XCTAssertTrue(proto->cel(1) == "session:inner");
}
- (void)testRulesWithTheSameTemplateKeepTheirOwnNames {
  Tree t;
  t.rules->push_back({.name = "session:{id}",
                      .identities = {{ProcessAnnotationRule::Kind::kPath, "/agent"}},
                      .pid_env = "AGENT_PID",
                      .decorators = {{"id", "OTHER"}}});
  auto child = t.Exec(t.Fork(t.Agent(), 3), {.environment = {{"SESSION", "one"}, {"OTHER", "two"}},
                                             .agent_pids = {{"AGENT_PID", "2"}}});
  XCTAssertTrue(t.tree->HasAnnotation(child, "session:one"));
  XCTAssertTrue(t.tree->HasAnnotation(child, "session:two"),
                @"Rules with the same template keep separate agent markers");
  t.rules = std::make_shared<std::vector<ProcessAnnotationRule>>(*t.rules);
  std::swap(t.rules->front(), t.rules->back());
  auto next = t.Child(child, 4, "three", "2");
  XCTAssertFalse(t.tree->HasAnnotation(next, "session:one"));
  XCTAssertTrue(t.tree->HasAnnotation(next, "session:two"));
  XCTAssertTrue(t.tree->HasAnnotation(next, "session:three"));
  t.rules = std::make_shared<std::vector<ProcessAnnotationRule>>(*t.rules);
  t.rules->back().decorators.front().env = "SESSION2";
  auto changed = t.Exec(t.Fork(next, 5),
                        {.environment = {{"OTHER", "four"}}, .agent_pids = {{"AGENT_PID", "2"}}});
  XCTAssertTrue(t.tree->HasAnnotation(changed, "session:four"));
  XCTAssertFalse(t.tree->HasAnnotation(changed, "session:two"),
                 @"Changed duplicate rules cannot steal a sibling's inherited name");
  XCTAssertFalse(t.tree->HasAnnotation(changed, "session:three"));
}
- (void)testFailedMatchesKeepInheritedNamesAndEmptyConfigurationClearsThem {
  Tree t;
  auto child = t.Child(t.Agent(), 3, "outer", "2");
  auto empty = t.Child(child, 4, "", "2");
  XCTAssertTrue(t.tree->HasAnnotation(empty, "session:outer"));
  auto unresolved = std::make_shared<std::vector<ProcessAnnotationRule>>(*t.rules);
  unresolved->front().name = "missing:{unknown}";
  t.rules = unresolved;
  auto missing = t.Child(t.Agent({1, 1}, 5), 6, "new", "5");
  XCTAssertFalse(t.tree->HasAnnotation(missing, "missing:{unknown}"));
  t.rules = std::make_shared<std::vector<ProcessAnnotationRule>>();
  auto cleared = t.Exec(child);
  XCTAssertFalse(t.tree->HasAnnotation(cleared, "session:outer"));
}
- (void)testLiveTargetChangesStopThePreviousAgentFromCreatingNames {
  for (bool empty : {false, true}) {
    Tree t;
    auto child = t.Child(t.Agent(), 3, "old", "2");
    auto expanded = std::make_shared<std::vector<ProcessAnnotationRule>>(*t.rules);
    expanded->front().identities.insert(expanded->front().identities.begin(),
                                        {ProcessAnnotationRule::Kind::kTeamID, "OTHER"});
    t.rules = expanded;
    auto still_matched = t.Child(child, 5, "expanded", "2");
    XCTAssertTrue(t.tree->HasAnnotation(still_matched, "session:expanded"));
    auto replacement = std::make_shared<std::vector<ProcessAnnotationRule>>(*t.rules);
    replacement->front().identities =
        empty ? std::vector<ProcessAnnotationRule::Identity>{}
              : std::vector<ProcessAnnotationRule::Identity>{
                    {ProcessAnnotationRule::Kind::kSigningID, "OTHER:agent"}};
    t.rules = replacement;
    auto next = t.Child(child, 4, "new", "2");
    XCTAssertFalse(t.tree->HasAnnotation(next, "session:new"));
    XCTAssertTrue(t.tree->HasAnnotation(next, "session:old"));
  }
}
- (void)testSigningIDAndCDHashMatchOnlyTheExactIdentity {
  const std::string cdhash(20, static_cast<char>(0xab));
  std::string hex;
  for (int i = 0; i < 20; ++i)
    hex += "ab";
  std::string upper = hex;
  for (char& c : upper)
    c = static_cast<char>(toupper(c));
  using R = ProcessAnnotationRule;
  for (const auto& [kind, value, team, matches] :
       std::vector<std::tuple<R::Kind, std::string, std::string, bool>>{
           {R::Kind::kSigningID, "TEAM:agent", "TEAM", true},
           {R::Kind::kSigningID, "TEAMXagent", "TEAM", false},
           {R::Kind::kSigningID, "TEAM:agen", "TEAM", false},
           {R::Kind::kSigningID, "TEAM:agentX", "TEAM", false},
           {R::Kind::kSigningID, "OTHER:agent", "TEAM", false},
           {R::Kind::kSigningID, ":agent", "", false},
           {R::Kind::kCDHash, hex, "TEAM", true},
           {R::Kind::kCDHash, upper, "TEAM", false},
           {R::Kind::kCDHash, hex.substr(2), "TEAM", false},
       }) {
    Tree t;
    t.rules->front().identities = {{kind, value}};
    auto agent =
        t.Exec(t.Fork({1, 1}, 2), {.executable = "/agent",
                                   .code_signing = CodeSigningInfo{
                                       .signing_id = "agent", .team_id = team, .cdhash = cdhash}});
    XCTAssertEqual(t.tree->HasAnnotation(t.Child(agent, 3, "value", "2"), "session:value"), matches,
                   @"identity %s", value.c_str());
  }
}
- (void)testNamesHonorEachPropagationMode {
  using P = santa::ProcessAnnotatorPropagation;
  for (auto [mode, fork_keeps, exec_keeps] : std::vector<std::tuple<P, bool, bool>>{
           {P::kUnspecified, true, true},
           {P::kNone, false, false},
           {P::kForkOnly, true, false},
           {P::kExecOnly, false, true},
           {P::kForkAndExec, true, true},
       }) {
    Tree t;
    t.rules->front().propagation = mode;
    auto child = t.Child(t.Agent(), 3, "value", "2");
    auto fork = t.Fork(child, 4);
    XCTAssertEqual(t.tree->HasAnnotation(fork, "session:value"), fork_keeps);
    XCTAssertTrue(t.tree->HasAnnotation(child, "session:value"));
    auto exec = t.Exec(child);
    XCTAssertEqual(t.tree->HasAnnotation(exec, "session:value"), exec_keeps);
  }
}
- (void)testAnnotationIdentityUsesTheNearestSource {
  Tree t;
  t.rules->front().identities = {{ProcessAnnotationRule::Kind::kAnnotation, "AGENT"}};
  auto agent = t.Agent();
  AddCELAnnotation(*t.tree, agent, "AGENT", {.fork = true, .exec = true});
  auto child = t.Child(agent, 3, "cel", "2");
  XCTAssertTrue(t.tree->HasAnnotation(child, "session:cel"));
  auto nested = t.Agent(child, 5);
  AddCELAnnotation(*t.tree, nested, "AGENT", {.fork = true, .exec = true});
  auto inner = t.Child(nested, 6, "nested", "5");
  XCTAssertTrue(t.tree->HasAnnotation(inner, "session:nested"));
  XCTAssertFalse(t.tree->HasAnnotation(inner, "session:cel"));
  XCTAssertFalse(t.tree->HasAnnotation(t.Child({1, 1}, 4, "other", "1"), "session:other"));

  Tree duplicate;
  *duplicate.rules = {{.name = "{outer}",
                       .identities = {{ProcessAnnotationRule::Kind::kPath, "/outer"}},
                       .decorators = {{"outer", "OUTER"}}},
                      {.name = "{inner}",
                       .identities = {{ProcessAnnotationRule::Kind::kPath, "/inner"}},
                       .decorators = {{"inner", "INNER"}}},
                      {.name = "picked:{id}",
                       .identities = {{ProcessAnnotationRule::Kind::kAnnotation, "shared"}},
                       .pid_env = "AGENT_PID",
                       .decorators = {{"id", "SESSION"}}}};
  auto outer_agent = duplicate.Exec(duplicate.Fork({1, 1}, 2), {.executable = "/outer"});
  auto outer_name =
      duplicate.Exec(duplicate.Fork(outer_agent, 3), {.environment = {{"OUTER", "shared"}}});
  auto inner_agent = duplicate.Exec(duplicate.Fork(outer_name, 4), {.executable = "/inner"});
  auto inner_name =
      duplicate.Exec(duplicate.Fork(inner_agent, 5), {.environment = {{"INNER", "shared"}}});
  auto chosen = duplicate.Child(inner_name, 6, "chosen", "5");
  XCTAssertTrue(duplicate.tree->HasAnnotation(chosen, "picked:chosen"),
                @"Duplicate names select the nearest source PID");
}
- (void)testScanAnnotatesAgentsThatRunBeforeTheListIsStored {
  Tree t;
  auto agent =
      t.Running({1, 1}, 2,
                {.executable = "/agent",
                 .code_signing = CodeSigningInfo{.signing_id = "agent", .team_id = "TEAM"}});
  auto shell = t.Running(agent, 3, {.executable = "/bin/zsh"});
  auto worker = t.Fork(shell, 4);
  auto wrong_pid = t.Running(agent, 5, {.executable = "/bin/zsh"});
  auto outside = t.Running({1, 1}, 6, {.executable = "/bin/zsh"});
  auto exited =
      t.Running({1, 1}, 7,
                {.executable = "/agent",
                 .code_signing = CodeSigningInfo{.signing_id = "agent", .team_id = "TEAM"}});
  auto orphan = t.Running(exited, 8, {.executable = "/bin/zsh"});
  absl::flat_hash_map<pid_t, std::pair<std::string, std::string>> env = {
      {3, {"one", "2"}}, {5, {"bad", "99"}}, {6, {"outside", "2"}}, {8, {"orphan", "7"}}};
  std::vector<pid_t> reads;
  auto scan = [&] {
    ConfiguredAnnotator::Scan(*t.tree, t.rules, [&](const Pid& pid, Program& program) {
      reads.push_back(pid.pid);
      if (pid.pid == 7) return false;
      if (auto it = env.find(pid.pid); it != env.end()) {
        program.environment["SESSION"] = it->second.first;
        program.agent_pids["AGENT_PID"] = it->second.second;
      }
      return true;
    });
  };
  scan();
  XCTAssertTrue(t.tree->HasAnnotation(shell, "session:one"));
  XCTAssertTrue(t.tree->HasAnnotation(worker, "session:one"));
  XCTAssertFalse(t.tree->HasAnnotation(wrong_pid, "session:bad"));
  XCTAssertFalse(t.tree->HasAnnotation(outside, "session:outside"));
  XCTAssertFalse(t.tree->HasAnnotation(orphan, "session:orphan"),
                 @"A process whose agent exited gets nothing");
  std::sort(reads.begin(), reads.end());
  XCTAssertTrue(reads == (std::vector<pid_t>{2, 3, 5, 7}),
                @"The scan reads only matched subtrees and skips the subtree of a gone process");

  // A live exec under the marked agent gets its name. A scan for a new list
  // keeps that name.
  auto live = t.Child(agent, 9, "live", "2");
  XCTAssertTrue(t.tree->HasAnnotation(live, "session:live"));
  t.rules = std::make_shared<std::vector<ProcessAnnotationRule>>(*t.rules);
  env[9] = {"rescanned", "2"};
  scan();
  XCTAssertTrue(t.tree->HasAnnotation(live, "session:live"));
  XCTAssertFalse(t.tree->HasAnnotation(live, "session:rescanned"));

  // A new list that matches another agent annotates that agent's subtree.
  t.rules = std::make_shared<std::vector<ProcessAnnotationRule>>(*t.rules);
  t.rules->front().identities = {{ProcessAnnotationRule::Kind::kFileName, "zsh"}};
  auto outside_child = t.Running(outside, 10, {.executable = "/bin/cat"});
  env[10] = {"outside", "6"};
  scan();
  XCTAssertTrue(t.tree->HasAnnotation(outside_child, "session:outside"));

  // A nested agent whose parent shell exited is still scanned.
  Tree u;
  const Program agent_program = {
      .executable = "/agent",
      .code_signing = CodeSigningInfo{.signing_id = "agent", .team_id = "TEAM"}};
  auto outer = u.Running({1, 1}, 2, agent_program);
  auto gone_shell = u.Running(outer, 3, {.executable = "/bin/zsh"});
  auto nested = u.Running(gone_shell, 4, agent_program);
  u.tree->HandleExit(u.time++, **u.tree->Get(gone_shell));
  u.time += 1ULL << 40;  // Past the default removal grace, so the shell is reaped.
  auto nested_child = u.Running(nested, 5, {.executable = "/bin/cat"});
  XCTAssertFalse(u.tree->Get(gone_shell).has_value());
  ConfiguredAnnotator::Scan(*u.tree, u.rules, [&](const Pid& pid, Program& program) {
    if (pid.pid == 5) {
      program.environment["SESSION"] = "nested";
      program.agent_pids["AGENT_PID"] = "4";
    }
    return true;
  });
  XCTAssertTrue(u.tree->HasAnnotation(nested_child, "session:nested"),
                @"A matched process under an exited parent is a scan root");
}
- (void)testMarkerOnlyProcessesExportNoAnnotations {
  Tree t;
  auto agent = t.Agent();
  XCTAssertFalse(t.tree->ExportAnnotations(agent).has_value(),
                 @"The agent is marked but has no name");
  XCTAssertFalse(t.tree->ExportAnnotations(t.Child(agent, 3, "bad", "99")).has_value(),
                 @"A descendant that fails the PID check has only the marker");
  auto named = t.tree->ExportAnnotations(t.Child(agent, 4, "good", "2"));
  XCTAssertTrue(named.has_value());
  XCTAssertEqual(named->cel_size(), 1);
}
- (void)testScanMatchesLiveExecsForEachPropagationMode {
  using P = santa::ProcessAnnotatorPropagation;
  for (P mode : {P::kUnspecified, P::kNone, P::kForkOnly, P::kExecOnly, P::kForkAndExec}) {
    Tree live;
    live.rules->front().propagation = mode;
    auto live_child = live.Child(live.Agent(), 3, "value", "2");
    auto live_fork = live.Fork(live_child, 4);
    auto live_failed = live.Child(live_child, 5, "", "2");

    Tree scanned;
    scanned.rules->front().propagation = mode;
    auto agent = scanned.Running(
        {1, 1}, 2,
        {.executable = "/agent",
         .code_signing = CodeSigningInfo{.signing_id = "agent", .team_id = "TEAM"}});
    auto child = scanned.Running(agent, 3, {.executable = "/child"});
    auto fork = scanned.Fork(child, 4);
    auto failed = scanned.Running(child, 5, {.executable = "/child"});
    ConfiguredAnnotator::Scan(*scanned.tree, scanned.rules, [&](const Pid& pid, Program& program) {
      if (pid.pid == 3) {
        program.environment["SESSION"] = "value";
        program.agent_pids["AGENT_PID"] = "2";
      }
      return true;
    });

    XCTAssertTrue(scanned.tree->HasAnnotation(child, "session:value"));
    XCTAssertEqual(scanned.tree->HasAnnotation(fork, "session:value"),
                   live.tree->HasAnnotation(live_fork, "session:value"), @"mode %d",
                   static_cast<int>(mode));
    XCTAssertEqual(scanned.tree->HasAnnotation(failed, "session:value"),
                   live.tree->HasAnnotation(live_failed, "session:value"), @"mode %d",
                   static_cast<int>(mode));
  }
}
@end
