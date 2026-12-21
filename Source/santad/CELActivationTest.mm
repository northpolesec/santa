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

#import "Source/santad/CELActivation.h"

#import <EndpointSecurity/EndpointSecurity.h>
#import <Foundation/Foundation.h>
#include <Kernel/kern/cs_blobs.h>
#import <XCTest/XCTest.h>

#include <cstring>
#include <memory>
#include <string>
#include <vector>

#import "Source/common/SNTProcessAnnotator.h"
#include "Source/common/TestUtils.h"
#include "Source/common/cel/Activation.h"
#include "Source/common/cel/CELV1.h"
#include "Source/common/cel/Evaluator.h"
#include "Source/common/es/Message.h"
#include "Source/common/es/MockEndpointSecurityAPI.h"
#include "Source/common/processtree/SNTEndpointSecurityAdapter.h"
#include "Source/common/processtree/annotations/configured.h"
#include "Source/common/processtree/process.h"
#include "Source/common/processtree/process_tree_test_helpers.h"
#include "Source/santad/CELv2Engine.h"

using santa::Message;
using santa::santad::process_tree::Pid;
using santa::santad::process_tree::ProcessTreeTestPeer;

namespace {

// A distinctive CS_CDHASH_LEN-byte raw cdhash.
std::string MakeRawCDHash() {
  std::string raw(CS_CDHASH_LEN, '\0');
  for (size_t i = 0; i < raw.size(); i++) {
    raw[i] = static_cast<char>(0xA0 + i);
  }
  return raw;
}

}  // namespace

@interface CELActivationTest : XCTestCase
@end

@implementation CELActivationTest

// The exec ingest path (InformFromESEvent) must store the ES cdhash as raw
// bytes in the tree, not a hex string.
- (void)testExecIngestStoresRawCDHash {
  auto tree = std::make_shared<ProcessTreeTestPeer>(
      std::vector<std::unique_ptr<santa::santad::process_tree::Annotator>>{});
  auto init = tree->InsertInit();

  // Execing process E, forked from init and present in the tree.
  Pid ePid = {.pid = 10, .pidversion = 1};
  tree->HandleFork(1, init, ePid);

  es_file_t procFile = MakeESFile("/bin/e");
  es_process_t proc = MakeESProcess(&procFile, MakeAuditToken(10, 1), MakeAuditToken(1, 1));
  es_file_t targetFile = MakeESFile("/bin/t");
  es_process_t targetProc =
      MakeESProcess(&targetFile, MakeAuditToken(10, 2), MakeAuditToken(10, 1));
  targetProc.codesigning_flags = CS_SIGNED | CS_VALID;

  std::string rawCdhash = MakeRawCDHash();
  std::memcpy(targetProc.cdhash, rawCdhash.data(), CS_CDHASH_LEN);

  es_message_t esMsg = MakeESMessage(ES_EVENT_TYPE_NOTIFY_EXEC, &proc);
  esMsg.mach_time = 100;
  esMsg.event.exec.target = &targetProc;

  auto mockESApi = std::make_shared<MockEndpointSecurityAPI>();
  mockESApi->SetExpectationsRetainReleaseMessage();
  EXPECT_CALL(*mockESApi, ExecArgCount).WillRepeatedly(testing::Return(0));

  {
    Message msg(mockESApi, &esMsg);
    santa::santad::process_tree::InformFromESEvent(*tree, msg);
  }

  auto execd = tree->Get((Pid){.pid = 10, .pidversion = 2});
  XCTAssertTrue(execd.has_value());
  XCTAssertTrue((*execd)->program_->code_signing.has_value());
  const std::string& stored = (*execd)->program_->code_signing->cdhash;
  XCTAssertEqual(stored.size(), (size_t)CS_CDHASH_LEN);
  XCTAssertEqual(0, std::memcmp(stored.data(), rawCdhash.data(), CS_CDHASH_LEN));
}

- (void)testExecIngestKeepsOnlyConfiguredDecoratorVariables {
  auto tree = std::make_shared<ProcessTreeTestPeer>(
      std::vector<std::unique_ptr<santa::santad::process_tree::Annotator>>{});
  auto init = tree->InsertInit();
  tree->HandleFork(1, init, {.pid = 10, .pidversion = 1});

  SNTProcessAnnotator* annotator = [[SNTProcessAnnotator alloc]
      initWithName:@"session:{session}"
        identities:@[
          @{@4 : @"abc123"},
          [SNTProcessAnnotator identityWithKind:santa::ProcessAnnotatorIdentityKind::kSigningID
                                          value:@"TEAM:agent"]
        ]
       propagation:santa::ProcessAnnotatorPropagation::kUnspecified
            pidEnv:@"CLAUDE_PID"
        decorators:@{@"session" : @"SESSION", @"long" : @"LONG"}];
  santa::santad::process_tree::PublishProcessAnnotators(@[ annotator ]);
  @try {
    es_file_t file = MakeESFile("/bin/tool");
    es_process_t proc = MakeESProcess(&file, MakeAuditToken(10, 1), MakeAuditToken(1, 1));
    es_process_t target = MakeESProcess(&file, MakeAuditToken(10, 2), MakeAuditToken(10, 1));
    es_message_t esMsg = MakeESMessage(ES_EVENT_TYPE_NOTIFY_EXEC, &proc);
    esMsg.mach_time = 100;
    esMsg.event.exec.target = &target;

    std::vector<std::string> env = {"SESSION=session-value", "CLAUDE_PID=7",
                                    "UNRELATED=discard-this", "LONG=" + std::string(129, 'x')};
    auto esapi = std::make_shared<MockEndpointSecurityAPI>();
    esapi->SetExpectationsRetainReleaseMessage();
    EXPECT_CALL(*esapi, ExecArgCount).WillOnce(testing::Return(0));
    EXPECT_CALL(*esapi, ExecEnvCount).WillOnce(testing::Return(static_cast<uint32_t>(env.size())));
    EXPECT_CALL(*esapi, ExecEnv(testing::_, testing::_))
        .WillRepeatedly([&env](const es_event_exec_t*, uint32_t index) {
          return es_string_token_t{.length = env[index].size(), .data = env[index].data()};
        });
    {
      Message message(esapi, &esMsg);
      santa::santad::process_tree::InformFromESEvent(*tree, message);
    }
    auto execd = tree->Get((Pid){.pid = 10, .pidversion = 2});
    XCTAssertTrue(execd.has_value());
    const auto& retained = (*execd)->program_->environment;
    XCTAssertEqual(retained.size(), 1u, @"Only the configured, bounded decorator value remains");
    XCTAssertTrue(retained.contains("SESSION"));
    XCTAssertCppStringEqual(retained.at("SESSION"), "session-value");
    XCTAssertFalse(retained.contains("UNRELATED"));
    XCTAssertFalse(retained.contains("CLAUDE_PID"));
    XCTAssertFalse(retained.contains("LONG"));
    XCTAssertTrue((*execd)->program_->agent_pids.empty(), @"PID inputs do not remain in the tree");
    const auto& identities = (*execd)->program_->annotation_rules->front().identities;
    XCTAssertEqual(identities.size(), 1u, @"santad drops SHA-256 target identities");
    XCTAssertCppStringEqual(identities.front().value, "TEAM:agent");
    XCTBubbleMockVerifyAndClearExpectations(esapi.get());
  } @finally {
    santa::santad::process_tree::PublishProcessAnnotators(nil);
  }
}

// A caller may release the block as soon as it has built an activation, so the
// activation must keep alive everything its lookups read. A v1 activation reads
// nothing from the process tree, so it does not hold a reference to it.
- (void)testActivationOutlivesTheBlockThatBuiltIt {
  auto tree = std::make_shared<ProcessTreeTestPeer>(
      std::vector<std::unique_ptr<santa::santad::process_tree::Annotator>>{});
  std::weak_ptr<ProcessTreeTestPeer> weakTree = tree;

  es_file_t file = MakeESFile("/bin/tool");
  es_process_t proc = MakeESProcess(&file, MakeAuditToken(30, 1), MakeAuditToken(1, 1));
  es_message_t esMsg = MakeESMessage(ES_EVENT_TYPE_AUTH_EXEC, &proc);

  auto mockESApi = std::make_shared<MockEndpointSecurityAPI>();
  mockESApi->SetExpectationsRetainReleaseMessage();
  EXPECT_CALL(*mockESApi, ExecArgs)
      .WillOnce(testing::Return(std::vector<std::string>{"/bin/tool", "--check"}));
  Message msg(mockESApi, &esMsg);

  std::unique_ptr<::google::api::expr::runtime::BaseActivation> base;
  @autoreleasepool {
    ActivationCallbackBlock block = santa::CreateCELActivationBlock(
        msg, /*signingID=*/nil, /*teamID=*/nil, /*isPlatformBinary=*/NO, /*signingTime=*/nil,
        /*secureSigningTime=*/nil, /*entitlements=*/nil, std::move(tree));
    base = block(/*useV2=*/false);
  }

  // The block held the only reference to the tree, and the v1 activation took none.
  XCTAssertTrue(weakTree.expired());

  // block(useV2=false) always builds a concrete Activation<CELV1>.
  auto* activation = static_cast<santa::cel::Activation<santa::cel::CELV1>*>(base.get());
  auto evaluator = santa::cel::Evaluator<santa::cel::CELV1>::Create();
  XCTAssertTrue(evaluator.ok());
  auto result = evaluator.value()->CompileAndEvaluate(
      "args[1] == '--check' ? ALLOWLIST : BLOCKLIST", *activation);
  XCTAssertTrue(result.ok());
  XCTAssertEqual(result.value().value, santa::cel::CELV1::ReturnValue::ALLOWLIST);

  XCTBubbleMockVerifyAndClearExpectations(mockESApi.get());
}

- (void)testActivationReadsEnvValues {
  auto tree = std::make_shared<ProcessTreeTestPeer>(
      std::vector<std::unique_ptr<santa::santad::process_tree::Annotator>>{});

  es_file_t file = MakeESFile("/bin/tool");
  es_process_t proc = MakeESProcess(&file, MakeAuditToken(30, 1), MakeAuditToken(1, 1));
  es_message_t esMsg = MakeESMessage(ES_EVENT_TYPE_AUTH_EXEC, &proc);

  auto mockESApi = std::make_shared<MockEndpointSecurityAPI>();
  mockESApi->SetExpectationsRetainReleaseMessage();
  EXPECT_CALL(*mockESApi, ExecEnvValues)
      .WillOnce(testing::Return(
          std::map<std::string, std::vector<std::string>>{{"X", {"a", "b"}}, {"Y", {}}}));
  Message msg(mockESApi, &esMsg);

  ActivationCallbackBlock block = santa::CreateCELActivationBlock(
      msg, /*signingID=*/nil, /*teamID=*/nil, /*isPlatformBinary=*/NO, /*signingTime=*/nil,
      /*secureSigningTime=*/nil, /*entitlements=*/nil, std::move(tree));
  auto base = block(/*useV2=*/false);

  auto* activation = static_cast<santa::cel::Activation<santa::cel::CELV1>*>(base.get());
  auto evaluator = santa::cel::Evaluator<santa::cel::CELV1>::Create();
  XCTAssertTrue(evaluator.ok());
  auto result = evaluator.value()->CompileAndEvaluate(
      "env_values.X == ['a', 'b'] && size(env_values.Y) == 0 ? ALLOWLIST : BLOCKLIST", *activation);
  XCTAssertTrue(result.ok(), @"%s", result.status().ToString().c_str());
  XCTAssertEqual(result.value().value, santa::cel::CELV1::ReturnValue::ALLOWLIST);
  XCTAssertFalse(result.value().cacheable);

  XCTBubbleMockVerifyAndClearExpectations(mockESApi.get());
}

// In a build without CEL v2, the block builds no v2 activation, and still
// builds a v1 one.
- (void)testNoCELv2ActivationWithoutCELv2 {
  if (santa::CELv2Engine::Create()) return;

  auto tree = std::make_shared<ProcessTreeTestPeer>(
      std::vector<std::unique_ptr<santa::santad::process_tree::Annotator>>{});

  es_file_t file = MakeESFile("/bin/tool");
  es_process_t proc = MakeESProcess(&file, MakeAuditToken(30, 1), MakeAuditToken(1, 1));
  es_message_t esMsg = MakeESMessage(ES_EVENT_TYPE_AUTH_EXEC, &proc);

  auto mockESApi = std::make_shared<MockEndpointSecurityAPI>();
  mockESApi->SetExpectationsRetainReleaseMessage();
  Message msg(mockESApi, &esMsg);

  ActivationCallbackBlock block = santa::CreateCELActivationBlock(
      msg, /*signingID=*/nil, /*teamID=*/nil, /*isPlatformBinary=*/NO, /*signingTime=*/nil,
      /*secureSigningTime=*/nil, /*entitlements=*/nil, std::move(tree));
  XCTAssertTrue(block(/*useV2=*/true) == nullptr);
  XCTAssertTrue(block(/*useV2=*/false) != nullptr);

  XCTBubbleMockVerifyAndClearExpectations(mockESApi.get());
}

@end
