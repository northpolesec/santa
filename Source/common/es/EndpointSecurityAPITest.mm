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

#include <EndpointSecurity/EndpointSecurity.h>
#import <XCTest/XCTest.h>

#include <map>
#include <memory>
#include <string>
#include <vector>

#include "Source/common/es/EndpointSecurityAPI.h"

// The env entries are packed into the real exec event, so a synthetic event
// can't hold them. These overrides take the place of the EndpointSecurity
// library functions that EndpointSecurityAPI calls.
static std::vector<std::string> gEnv;

uint32_t es_exec_env_count(const es_event_exec_t* _Nonnull event) {
  return (uint32_t)gEnv.size();
}

es_string_token_t es_exec_env(const es_event_exec_t* _Nonnull event, uint32_t index) {
  return es_string_token_t{.length = gEnv[index].size(), .data = gEnv[index].c_str()};
}

@interface EndpointSecurityAPITest : XCTestCase
@end

@implementation EndpointSecurityAPITest

- (void)testExecEnvs {
  const std::string kMissing = "SANTA_ENV_VAL_MISSING_PLACEHOLDER";
  struct TestCase {
    std::vector<std::string> envp;
    std::map<std::string, std::string> want;
  };
  std::vector<TestCase> cases = {
      {{}, {}},
      {{"X=a", "Y=b=c", "Z="}, {{"X", "a"}, {"Y", "b=c"}, {"Z", ""}}},
      {{"X=a", "X=b"}, {{"X", "a"}}},
      {{"X=a", "X"}, {{"X", "a"}}},
      {{"X", "X=a"}, {{"X", "a"}}},
      {{"X"}, {{"X", kMissing}}},
      {{"X=", "X=a"}, {{"X", ""}}},
      {{"DYLD_X=a", "Y=1", "DYLD_X=b", "DYLD_X=c"}, {{"DYLD_X", "a:b:c"}, {"Y", "1"}}},
      {{"DYLD_X=a", "DYLD_X"}, {{"DYLD_X", "a"}}},
      {{"DYLD_X", "DYLD_X=a"}, {{"DYLD_X", "a"}}},
      {{"DYLD_X=a", "DYLD_X="}, {{"DYLD_X", "a:"}}},
      {{"DYLDX=a", "DYLDX=b"}, {{"DYLDX", "a"}}},
      {{"dyld_x=a", "dyld_x=b"}, {{"dyld_x", "a"}}},
      {{"X_DYLD_=a", "X_DYLD_=b"}, {{"X_DYLD_", "a"}}},
  };

  auto esapi = std::make_shared<santa::EndpointSecurityAPI>();
  es_event_exec_t event = {};
  for (size_t i = 0; i < cases.size(); i++) {
    gEnv = cases[i].envp;
    XCTAssertTrue(esapi->ExecEnvs(&event) == cases[i].want, @"case %zu", i);
  }
}

- (void)testExecEnvValues {
  struct TestCase {
    std::vector<std::string> envp;
    std::map<std::string, std::vector<std::string>> want;
  };
  std::vector<TestCase> cases = {
      {{}, {}},
      {{"X=a", "Y=b=c", "Z="}, {{"X", {"a"}}, {"Y", {"b=c"}}, {"Z", {""}}}},
      {{"X=a", "X=b"}, {{"X", {"a", "b"}}}},
      {{"X=a", "X", "X=b"}, {{"X", {"a", "b"}}}},
      {{"X"}, {{"X", {}}}},
      {{"X=", "X=a"}, {{"X", {"", "a"}}}},
      {{"DYLD_X=a", "Y=1", "DYLD_X=b"}, {{"DYLD_X", {"a", "b"}}, {"Y", {"1"}}}},
      {{"X", "X=a"}, {{"X", {"a"}}}},
      {{"=foo"}, {{"", {"foo"}}}},
      {{""}, {{"", {}}}},
      {{"=a", "=b"}, {{"", {"a", "b"}}}},
  };

  auto esapi = std::make_shared<santa::EndpointSecurityAPI>();
  es_event_exec_t event = {};
  for (size_t i = 0; i < cases.size(); i++) {
    gEnv = cases[i].envp;
    XCTAssertTrue(esapi->ExecEnvValues(&event) == cases[i].want, @"case %zu", i);
  }
}

@end
