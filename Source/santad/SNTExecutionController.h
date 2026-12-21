/// Copyright 2015-2022 Google Inc. All rights reserved.
/// Copyright 2024 North Pole Security, Inc.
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

#import <Foundation/Foundation.h>

#include <bsm/libbsm.h>

#include <memory>

#import "Source/common/SNTCommonEnums.h"
#include "Source/common/es/Message.h"
#include "Source/common/processtree/process_tree.h"
#include "Source/santad/PendingExecCoordinator.h"
#include "Source/santad/ProcessControl.h"
#import "Source/santad/SNTPolicyProcessor.h"
#include "Source/santad/SandboxExpectations.h"
#include "Source/santad/TTYWriter.h"

const static NSString* kBlockBinary = @"BlockBinary";
const static NSString* kAllowBinary = @"AllowBinary";
const static NSString* kAllowLocalBinary = @"AllowLocalBinary";
const static NSString* kBlockCertificate = @"BlockCertificate";
const static NSString* kAllowCertificate = @"AllowCertificate";
const static NSString* kBlockTeamID = @"BlockTeamID";
const static NSString* kAllowTeamID = @"AllowTeamID";
const static NSString* kBlockSigningID = @"BlockSigningID";
const static NSString* kAllowSigningID = @"AllowSigningID";
const static NSString* kAllowLocalSigningID = @"AllowLocalSigningID";
const static NSString* kBlockCDHash = @"BlockCDHash";
const static NSString* kAllowCDHash = @"AllowCDHash";
const static NSString* kBlockScope = @"BlockScope";
const static NSString* kAllowScope = @"AllowScope";
const static NSString* kAllowUnknown = @"AllowUnknown";
const static NSString* kBlockUnknown = @"BlockUnknown";
const static NSString* kAllowCompilerBinary = @"AllowCompilerBinary";
const static NSString* kAllowCompilerCDHash = @"AllowCompilerCDHash";
const static NSString* kAllowCompilerSigningID = @"AllowCompilerSigningID";
const static NSString* kAllowCompilerCELFallback = @"AllowCompilerCELFallback";
const static NSString* kAllowTransitive = @"AllowTransitive";
const static NSString* kUnknownEventState = @"Unknown";
const static NSString* kBlockLongPath = @"BlockLongPath";
const static NSString* kBlockCELFallback = @"BlockCELFallback";
const static NSString* kBlockBinaryMismatch = @"BlockBinaryMismatch";
const static NSString* kAllowCELFallback = @"AllowCELFallback";
const static NSString* kAllowPlatform = @"AllowPlatform";

// How an execution's identity went unconfirmed: the reason field of
// /santa/unverified_executions.
const static NSString* kUnverifiedUnreadable = @"Unreadable";
const static NSString* kUnverifiedChangedUnevaluable = @"ChangedUnevaluable";
const static NSString* kUnverifiedChanged = @"Changed";
const static NSString* kUnverifiedVendorMatched = @"VendorMatched";

@class SNTBelievableClock;
@class SNTCachedDecision;
@class SNTEventTable;
@class SNTNotificationQueue;
@class SNTRuleTable;
@class SNTSyncdQueue;
@class SNTTimedRuleKills;

using LogExecutionBlock = void (^)(santa::Message esMsg);

///
///  SNTExecutionController is responsible for handling binary execution requests:
///    + Uses SNTPolicyProcessor to make a decision about whether to allow or deny the binary.
///    + Sending the decision to the kernel as soon as possible
///    + (If denied or unknown) Storing details about the execution event to the database
///      for upload and spwaning santactl to quickly try and send that to the server.
///    + (If denied) Potentially sending a message to SantaGUI to notify the user
///
@interface SNTExecutionController : NSObject

///
///  Both `timedRuleKills` and `believableClock` are non-nil in the daemon. In
///  tests a nil clock falls back to the system clock and logs, and a nil
///  timedRuleKills silently records nothing.
///
- (instancetype)
         initWithRuleTable:(SNTRuleTable*)ruleTable
                eventTable:(SNTEventTable*)eventTable
             notifierQueue:(SNTNotificationQueue*)notifierQueue
                syncdQueue:(SNTSyncdQueue*)syncdQueue
                    logger:(LogExecutionBlock)logger
                 ttyWriter:(std::shared_ptr<santa::TTYWriter>)ttyWriter
           policyProcessor:(SNTPolicyProcessor*)policyProcessor
       processControlBlock:(santa::ProcessControlBlock)processControlBlock
               processTree:(std::shared_ptr<santa::santad::process_tree::ProcessTree>)processTree
       sandboxExpectations:(std::shared_ptr<santa::SandboxExpectations>)sandboxExpectations
            timedRuleKills:(SNTTimedRuleKills*)timedRuleKills
           believableClock:(SNTBelievableClock*)believableClock
    pendingExecCoordinator:(std::shared_ptr<santa::PendingExecCoordinator>)pendingExecCoordinator;

///
///  Handles the logic of deciding whether to allow the binary to run or not, sends the response to
///  the given `postAction` block. Also logs the event to the log and if necessary stores the event
///  in the database and sends a notification to the GUI agent.
///
///  @param esMsg The message received from the EndpointSecurity event provider.
///  @param existingDecision A previously cached decision containing pre-computed identity data
///      (SHA-256, codesign info, etc.) that can be reused to skip expensive recomputation.
///      Pass nil for a fresh evaluation.
///  @param postAction Block invoked with the resulting SNTAction and the SNTCachedDecision
///      used to make the decision. The caller uses these to update the auth result cache
///      and respond to EndpointSecurity. Returns whether the ES response succeeded.
///
- (void)validateExecEvent:(const santa::Message&)esMsg
           cachedDecision:(SNTCachedDecision*)existingDecision
               postAction:(bool (^)(SNTAction, SNTCachedDecision*))postAction;

///
///  Handles the logic of deciding whether to allow a pid_suspend/pid_resume through to a binary or
///  not, sends the response to the given `postAction` block.
///
///  @param message The message reveived from the EndpointSecurity event provider.
///  @param postAction The block invoked with the desired response result.
///
- (void)validateSuspendResumeEvent:(const santa::Message&)esMsg
                        postAction:(void (^)(bool))postAction;

///
///  Removes any record of the given process from the sandboxed-seatbelt tracking
///  cache. Called on process exit (via the tree-aware authorizer) so the cache
///  stays bounded by the set of live sandboxed seatbelt processes. Safe to call
///  for processes that were never recorded.
///
- (void)forgetSandboxedSeatbeltProc:(const audit_token_t&)token;

///
/// Perform light, synchronous processing of the given event to decide whether or not the
/// event should undergo full processing. The checks done by this function MUST NOT block
/// the thread (e.g. perform no XPC) and should be fast and efficient so as to mitigate
/// potential buildup of event backlog.
///
///  @param message The message received from the EndpointSecurity event provider.
///  @return bool True if the event should be processed, otherwise false.
///
- (bool)synchronousShouldProcessExecEvent:(const santa::Message&)esMsg;

@property(nonatomic, readonly) SNTRuleTable* ruleTable;

///
///  Flushes the user authorization approval cache. Should be called when rules change
///  to ensure policy updates take effect immediately.
///
- (void)flushAuthApprovalCache;

@end
