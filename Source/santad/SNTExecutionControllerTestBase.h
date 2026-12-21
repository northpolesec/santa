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

#ifndef SANTA_SANTAD_SNTEXECUTIONCONTROLLERTESTBASE_H
#define SANTA_SANTAD_SNTEXECUTIONCONTROLLERTESTBASE_H

#include <EndpointSecurity/ESTypes.h>
#import <Foundation/Foundation.h>
#import <XCTest/XCTest.h>

#include <memory>
#include <string>
#include <vector>

#import "Source/common/SNTCachedDecision.h"
#import "Source/common/SNTCommonEnums.h"
#import "Source/common/SNTConfigurator.h"
#import "Source/common/SNTRule.h"
#import "Source/common/SNTRuleIdentifiers.h"
#include "Source/common/es/Message.h"
#include "Source/santad/ProcessControl.h"
#import "Source/santad/SNTExecutionController.h"
#import "Source/santad/SNTNotificationQueue.h"
#include "Source/santad/SandboxExpectations.h"

@class SNTStoredExecutionEvent;

using santa::Message;

inline constexpr const char* kExampleSigningID = "example.signing.id";
inline constexpr const char* kExampleTeamID = "myteamid";

santa::ProcessControlBlock RecordingProcessControl(NSMutableArray<NSNumber*>* recorded,
                                                   bool suspendSucceeds);

@interface SNTExecutionController (Testing)
- (void)createRuleForStandaloneModeEvent:(SNTStoredExecutionEvent*)se;
@end

@interface SNTConfigurator (Testing)
- (instancetype)initWithSyncStateFile:(NSString*)syncStateFilePath
                            stateFile:(NSString*)stateFilePath
            syncStateAccessAuthorizer:(BOOL (^)(void))syncStateAccessAuthorizer
                stateAccessAuthorizer:(BOOL (^)(void))stateAccessAuthorizer;
@property NSMutableDictionary* configState;
@end

@interface SNTRule ()
// Making these properties readwrite makes some tests much easier to write.
@property(readwrite) SNTRuleState state;
@property(readwrite) SNTRuleType type;
@property(readwrite) NSString* customMsg;
@property(readwrite) NSString* celExpr;
@end

// The SNTExecutionController test fixture. It has no test methods, so a
// subclass runs only its own tests.
@interface SNTExecutionControllerTestBase : XCTestCase {
 @protected
  std::shared_ptr<santa::SandboxExpectations> _sandboxExpectations;
}
@property id mockDecisionCache;
@property id mockConfigurator;
@property id mockCodesignChecker;
@property id mockFileInfo;
@property id mockRuleDatabase;
@property id mockEventDatabase;

@property SNTExecutionController* sut;
// What the policy processor answers when a held execution's rule is created.
@property BOOL transitiveRuleApplies;
// Order of a hold's decision-cache restore and its log, by the hold helper.
@property NSMutableArray<NSString*>* holdResolutionOrder;
// One entry per -holdExecution: of the held target in the last transitive hold run.
@property NSMutableArray<NSNumber*>* heldExecutionMarks;

- (void)validateExecEvent:(SNTAction)wantAction
             messageSetup:(void (^)(es_message_t*))messageSetupBlock;
- (void)validateExecEvent:(SNTAction)wantAction;
- (void)validateExecEvent:(SNTAction)wantAction
                     args:(std::vector<std::string>)args
             messageSetup:(void (^)(es_message_t*))messageSetupBlock;

- (SNTCachedDecision*)postedDecisionForExecEvent:(SNTAction)wantAction
                                  cachedDecision:(SNTCachedDecision*)cachedDecision
                                    messageSetup:(void (^)(es_message_t*))messageSetupBlock;
- (SNTCachedDecision*)postedDecisionForExecEvent:(SNTAction)wantAction
                                      controller:(SNTExecutionController*)controller
                                  cachedDecision:(SNTCachedDecision*)cachedDecision
                                    messageSetup:(void (^)(es_message_t*))messageSetupBlock;

- (void)stubRule:(SNTRule*)rule forIdentifiers:(struct RuleIdentifiers)wantIdentifiers;
- (void)stubExecutableIntegrityPolicy:(SNTExecutableIntegrityPolicy)policy;
- (void)stubUnconfirmedIdentity;
- (void)stubMatchingOnDiskSigningID;
- (void)stubUnrescuableMismatch;
- (void)stubUnrescuableMismatchWithOnDiskSigningID:(NSString*)onDiskSigningID
                                      onDiskTeamID:(NSString*)onDiskTeamID;

- (SNTExecutionController*)makeHoldableControllerWithNotifierQueue:(id)notifierQueue
                                                    processControl:
                                                        (santa::ProcessControlBlock)processControl;
- (SNTExecutionController*)
    makeHoldableControllerWithNotifierQueue:(id)notifierQueue
                             processControl:(santa::ProcessControlBlock)processControl
                                processTree:
                                    (std::shared_ptr<santa::santad::process_tree::ProcessTree>)
                                        processTree;
- (SNTExecutionController*)
    makeMonitorHoldControllerWithReplySink:(void (^)(NotificationReplyBlock))replySink
                             notifierQueue:(id __strong*)outQueue
                            processControl:(santa::ProcessControlBlock)processControl;
@end

#endif  // SANTA_SANTAD_SNTEXECUTIONCONTROLLERTESTBASE_H
