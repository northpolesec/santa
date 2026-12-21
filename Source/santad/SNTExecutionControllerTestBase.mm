/// Copyright 2015-2022 Google Inc. All rights reserved.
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

#import "Source/santad/SNTExecutionControllerTestBase.h"

#include <EndpointSecurity/ESTypes.h>
#include <Kernel/kern/cs_blobs.h>
#import <OCMock/OCMock.h>
#import <XCTest/XCTest.h>

#include <memory>
#include <string>
#include <vector>

#import "Source/common/MOLCodesignChecker.h"
#import "Source/common/SNTCachedDecision.h"
#import "Source/common/SNTCommonEnums.h"
#import "Source/common/SNTConfigurator.h"
#import "Source/common/SNTFileInfo.h"
#import "Source/common/SNTMetricSet.h"
#import "Source/common/SNTRule.h"
#import "Source/common/SNTRuleIdentifiers.h"
#include "Source/common/TestUtils.h"
#include "Source/common/es/MockEndpointSecurityAPI.h"
#import "Source/santad/DataLayer/SNTEventTable.h"
#import "Source/santad/DataLayer/SNTRuleTable.h"
#include "Source/santad/EntitlementsFilter.h"
#include "Source/santad/ProcessControl.h"
#import "Source/santad/SNTDecisionCache.h"
#import "Source/santad/SNTExecutionController.h"
#import "Source/santad/SNTNotificationQueue.h"
#import "Source/santad/SNTPolicyProcessor.h"
#include "Source/santad/SandboxExpectations.h"
#include "Source/santad/TTYWriter.h"

using PostActionBlock = bool (^)(SNTAction, SNTCachedDecision*);
using VerifyPostActionBlock = PostActionBlock (^)(SNTAction);

VerifyPostActionBlock verifyPostAction = ^PostActionBlock(SNTAction wantAction) {
  return ^bool(SNTAction gotAction, SNTCachedDecision* cd) {
    XCTAssertEqual(gotAction, wantAction);
    return true;
  };
};

// A process control block that records each operation and reports
// `suspendSucceeds` for Suspend (ProdSuspendResumeBlock kills a target it could
// not suspend and reports failure).
santa::ProcessControlBlock RecordingProcessControl(NSMutableArray<NSNumber*>* recorded,
                                                   bool suspendSucceeds) {
  return ^bool(audit_token_t token, santa::ProcessControl control) {
    @synchronized(recorded) {
      [recorded addObject:@((int)control)];
    }
    return control != santa::ProcessControl::Suspend || suspendSucceeds;
  };
}

@implementation SNTExecutionControllerTestBase

- (void)setUp {
  [super setUp];

  self.transitiveRuleApplies = YES;
  self.mockDecisionCache = OCMStrictClassMock([SNTDecisionCache class]);
  OCMStub([self.mockDecisionCache sharedCache]).andReturn(self.mockDecisionCache);
  OCMStub([self.mockDecisionCache cacheDecision:OCMOCK_ANY]).andReturn(YES);

  [[SNTMetricSet sharedInstance] reset];

  self.mockCodesignChecker = OCMClassMock([MOLCodesignChecker class]);
  OCMStub([self.mockCodesignChecker alloc]).andReturn(self.mockCodesignChecker);
  OCMStub([self.mockCodesignChecker initWithBinaryPath:OCMOCK_ANY error:[OCMArg setTo:NULL]])
      .andReturn(self.mockCodesignChecker);

  self.mockConfigurator = OCMClassMock([SNTConfigurator class]);
  OCMStub([self.mockConfigurator configurator]).andReturn(self.mockConfigurator);
  NSURL* url = [NSURL URLWithString:@"https://localhost/test"];
  OCMStub([self.mockConfigurator syncBaseURL]).andReturn(url);

  self.mockFileInfo = OCMClassMock([SNTFileInfo class]);
  OCMStub([self.mockFileInfo alloc]).andReturn(self.mockFileInfo);
  OCMStub([self.mockFileInfo initWithEndpointSecurityFile:NULL error:[OCMArg setTo:nil]])
      .ignoringNonObjectArgs()
      .andReturn(self.mockFileInfo);
  OCMStub([self.mockFileInfo codesignCheckerWithError:[OCMArg setTo:nil]])
      .andReturn(self.mockCodesignChecker);

  self.mockRuleDatabase = OCMClassMock([SNTRuleTable class]);
  self.mockEventDatabase = OCMClassMock([SNTEventTable class]);

  std::shared_ptr<santa::EntitlementsFilter> entitlementsFilter =
      santa::EntitlementsFilter::Create(@[], @[]);
  SNTPolicyProcessor* policyProcessor =
      [[SNTPolicyProcessor alloc] initWithRuleTable:self.mockRuleDatabase
                                 entitlementsFilter:entitlementsFilter];

  _sandboxExpectations = std::make_shared<santa::SandboxExpectations>();
  self.sut = [[SNTExecutionController alloc] initWithRuleTable:self.mockRuleDatabase
                                                    eventTable:self.mockEventDatabase
                                                 notifierQueue:nil
                                                    syncdQueue:nil
                                                        logger:nullptr
                                                     ttyWriter:santa::TTYWriter::Create(true)
                                               policyProcessor:policyProcessor
                                           processControlBlock:santa::ProdSuspendResumeBlock()
                                                   processTree:nullptr
                                           sandboxExpectations:_sandboxExpectations
                                                timedRuleKills:nil
                                               believableClock:nil
                                        pendingExecCoordinator:nullptr];
}

- (void)tearDown {
  // Make sure `self.sut` is deallocated before the mocks are deallocated and
  // call into `stopMocking`.
  self.sut = nil;
}

- (void)validateExecEvent:(SNTAction)wantAction
             messageSetup:(void (^)(es_message_t*))messageSetupBlock {
  [self validateExecEvent:wantAction args:{} messageSetup:messageSetupBlock];
}

- (void)validateExecEvent:(SNTAction)wantAction {
  [self validateExecEvent:wantAction messageSetup:nil];
}

// Like validateExecEvent:messageSetup: but also stubs the argument vector the
// CEL activation sees, so rules using `args` can be exercised.
//
// ExecArgs must be stubbed directly: EndpointSecurityAPI::ExecArgs calls the
// free es_exec_arg_count()/es_exec_arg() functions rather than the virtual
// ExecArgCount()/ExecArg() methods, so stubbing those has no effect here.
- (void)validateExecEvent:(SNTAction)wantAction
                     args:(std::vector<std::string>)args
             messageSetup:(void (^)(es_message_t*))messageSetupBlock {
  es_file_t file = MakeESFile("foo");
  es_process_t proc = MakeESProcess(&file);
  es_file_t fileExec = MakeESFile("bar", {
                                             .st_dev = 12,
                                             .st_ino = 34,
                                         });
  es_process_t procExec = MakeESProcess(&fileExec);
  procExec.is_platform_binary = false;
  procExec.codesigning_flags = CS_SIGNED | CS_VALID;
  es_message_t esMsg = MakeESMessage(ES_EVENT_TYPE_AUTH_EXEC, &proc);
  esMsg.event.exec.target = &procExec;

  if (messageSetupBlock) {
    messageSetupBlock(&esMsg);
  }

  auto mockESApi = std::make_shared<MockEndpointSecurityAPI>();
  mockESApi->SetExpectationsRetainReleaseMessage();
  EXPECT_CALL(*mockESApi, ExecArgs).WillRepeatedly(testing::Return(args));

  {
    Message msg(mockESApi, &esMsg);
    [self.sut validateExecEvent:msg cachedDecision:nil postAction:verifyPostAction(wantAction)];
  }

  XCTBubbleMockVerifyAndClearExpectations(mockESApi.get());
}

- (void)stubRule:(SNTRule*)rule forIdentifiers:(struct RuleIdentifiers)wantIdentifiers {
  OCMStub([self.mockRuleDatabase executionRuleForIdentifiers:wantIdentifiers useCache:YES])
      .ignoringNonObjectArgs()
      .andDo(^(NSInvocation* inv) {
        struct RuleIdentifiers gotIdentifiers = {};
        [inv getArgument:&gotIdentifiers atIndex:2];

        XCTAssertEqualObjects(gotIdentifiers.cdhash, wantIdentifiers.cdhash);
        XCTAssertEqualObjects(gotIdentifiers.binarySHA256, wantIdentifiers.binarySHA256);
        XCTAssertEqualObjects(gotIdentifiers.signingID, wantIdentifiers.signingID);
        XCTAssertEqualObjects(gotIdentifiers.certificateSHA256, wantIdentifiers.certificateSHA256);
        XCTAssertEqualObjects(gotIdentifiers.teamID, wantIdentifiers.teamID);
      })
      .andReturn(rule);
}

// Like validateExecEvent:messageSetup: but returns the decision the controller
// posted, so tests can assert on its fields.
- (SNTCachedDecision*)postedDecisionForExecEvent:(SNTAction)wantAction
                                  cachedDecision:(SNTCachedDecision*)cachedDecision
                                    messageSetup:(void (^)(es_message_t*))messageSetupBlock {
  return [self postedDecisionForExecEvent:wantAction
                               controller:self.sut
                           cachedDecision:cachedDecision
                             messageSetup:messageSetupBlock];
}

// Same, against controller.
- (SNTCachedDecision*)postedDecisionForExecEvent:(SNTAction)wantAction
                                      controller:(SNTExecutionController*)controller
                                  cachedDecision:(SNTCachedDecision*)cachedDecision
                                    messageSetup:(void (^)(es_message_t*))messageSetupBlock {
  __block SNTCachedDecision* posted = nil;
  __block BOOL didPost = NO;

  es_file_t file = MakeESFile("foo");
  es_process_t proc = MakeESProcess(&file);
  es_file_t fileExec = MakeESFile("bar", {
                                             .st_dev = 12,
                                             .st_ino = 34,
                                         });
  es_process_t procExec = MakeESProcess(&fileExec);
  procExec.is_platform_binary = false;
  procExec.codesigning_flags = CS_SIGNED | CS_VALID;
  es_message_t esMsg = MakeESMessage(ES_EVENT_TYPE_AUTH_EXEC, &proc);
  esMsg.event.exec.target = &procExec;

  if (messageSetupBlock) {
    messageSetupBlock(&esMsg);
  }

  auto mockESApi = std::make_shared<MockEndpointSecurityAPI>();
  mockESApi->SetExpectationsRetainReleaseMessage();
  EXPECT_CALL(*mockESApi, ExecArgs).WillRepeatedly(testing::Return(std::vector<std::string>{}));

  {
    Message msg(mockESApi, &esMsg);
    [controller validateExecEvent:msg
                   cachedDecision:cachedDecision
                       postAction:^bool(SNTAction gotAction, SNTCachedDecision* cd) {
                         XCTAssertEqual(gotAction, wantAction);
                         posted = cd;
                         didPost = YES;
                         return true;
                       }];
  }

  // The action comparison above lives inside the block, so a controller that
  // returns without posting would run none of it. Assert the block ran rather
  // than that it produced a decision.
  XCTAssertTrue(didPost, @"the controller returned without posting an action");

  XCTBubbleMockVerifyAndClearExpectations(mockESApi.get());
  return posted;
}

// Reports the file read for the target as not confirmed to be the file the
// event described.
- (void)stubUnconfirmedIdentity {
  OCMStub([self.mockFileInfo identityVerification]).andReturn(SNTFileInfoIdentityMismatch);
}

// The on-disk signature reports the same signing identifier the kernel did, so
// only the other conjuncts of the vendor comparison are under test.
- (void)stubMatchingOnDiskSigningID {
  OCMStub([self.mockCodesignChecker signingID]).andReturn(@(kExampleSigningID));
}

// The policy is read from the SNTConfigState captured at evaluation entry,
// which mirrors the configurator, so stubbing the configurator sets it.
- (void)stubExecutableIntegrityPolicy:(SNTExecutableIntegrityPolicy)policy {
  OCMStub([self.mockConfigurator executableIntegrityPolicy]).andReturn(policy);
}

// Sets up a mismatch that the signing-vendor match cannot rescue: the kernel
// reports no signing identifier, so the comparison can never match. This is the
// residual the policy governs.
- (void)stubUnrescuableMismatch {
  [self stubUnconfirmedIdentity];
  OCMStub([self.mockFileInfo SHA256]).andReturn(@"a");
}

// -stubUnrescuableMismatch plus an on-disk signed identity, which must never stand in for the
// kernel's.
- (void)stubUnrescuableMismatchWithOnDiskSigningID:(NSString*)onDiskSigningID
                                      onDiskTeamID:(NSString*)onDiskTeamID {
  [self stubUnconfirmedIdentity];
  OCMStub([self.mockFileInfo SHA256]).andReturn(@"a");
  OCMStub([self.mockCodesignChecker signingID]).andReturn(onDiskSigningID);
  OCMStub([self.mockCodesignChecker teamID]).andReturn(onDiskTeamID);
}

// Builds a controller that shares self.sut's mocks and rule table but can hold
// an execution safely: a notifier queue to hand the GUI reply block to, and a
// process-control block that records instead of signalling the stub token's pid.
- (SNTExecutionController*)makeHoldableControllerWithNotifierQueue:(id)notifierQueue
                                                    processControl:
                                                        (santa::ProcessControlBlock)processControl {
  return [self makeHoldableControllerWithNotifierQueue:notifierQueue
                                        processControl:processControl
                                           processTree:nullptr];
}

- (SNTExecutionController*)
    makeHoldableControllerWithNotifierQueue:(id)notifierQueue
                             processControl:(santa::ProcessControlBlock)processControl
                                processTree:
                                    (std::shared_ptr<santa::santad::process_tree::ProcessTree>)
                                        processTree {
  std::shared_ptr<santa::EntitlementsFilter> entitlementsFilter =
      santa::EntitlementsFilter::Create(@[], @[]);
  SNTPolicyProcessor* policyProcessor =
      [[SNTPolicyProcessor alloc] initWithRuleTable:self.mockRuleDatabase
                                 entitlementsFilter:entitlementsFilter];
  return [[SNTExecutionController alloc] initWithRuleTable:self.mockRuleDatabase
                                                eventTable:self.mockEventDatabase
                                             notifierQueue:notifierQueue
                                                syncdQueue:nil
                                                    logger:^(Message esMsg) {
                                                    }
                                                 ttyWriter:santa::TTYWriter::Create(true)
                                           policyProcessor:policyProcessor
                                       processControlBlock:processControl
                                               processTree:processTree
                                       sandboxExpectations:_sandboxExpectations
                                            timedRuleKills:nil
                                           believableClock:nil
                                    pendingExecCoordinator:nullptr];
}

// Monitor/Report controller whose prompts go to replySink. The caller stubs the rules.
- (SNTExecutionController*)
    makeMonitorHoldControllerWithReplySink:(void (^)(NotificationReplyBlock))replySink
                             notifierQueue:(id __strong*)outQueue
                            processControl:(santa::ProcessControlBlock)processControl {
  OCMStub([self.mockConfigurator clientMode]).andReturn(SNTClientModeMonitor);
  [self stubExecutableIntegrityPolicy:SNTExecutableIntegrityPolicyReport];

  id mockNotifierQueue = OCMClassMock([SNTNotificationQueue class]);
  OCMStub([mockNotifierQueue addEvent:OCMOCK_ANY
                    withCustomMessage:OCMOCK_ANY
                            customURL:OCMOCK_ANY
                eventDetailButtonText:OCMOCK_ANY
                          configState:OCMOCK_ANY
                             andReply:OCMOCK_ANY])
      .andDo(^(NSInvocation* invocation) {
        __unsafe_unretained NotificationReplyBlock block;
        [invocation getArgument:&block atIndex:7];
        replySink([block copy]);
      });
  *outQueue = mockNotifierQueue;

  return [self makeHoldableControllerWithNotifierQueue:mockNotifierQueue
                                        processControl:processControl];
}

@end
