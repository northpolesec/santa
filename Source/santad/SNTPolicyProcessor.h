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

#include <EndpointSecurity/EndpointSecurity.h>
#import <Foundation/Foundation.h>
#include <memory>

#import "Source/common/MOLCertificate.h"
#import "Source/common/SNTCommonEnums.h"
#import "Source/common/SNTConfigState.h"
#import "Source/common/SNTRule.h"
#import "Source/common/SNTRuleIdentifiers.h"
#include "Source/santad/EntitlementsFilter.h"

// CEL headers have warnings and our config turns them into errors.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wshorten-64-to-32"
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include "eval/public/base_activation.h"
#pragma clang diagnostic pop

@class MOLCodesignChecker;
@class SNTCachedDecision;
@class SNTFileInfo;
@class SNTRuleTable;

// Block type that returns a santa::cel::Activation object for the given Message
// and MOLCodesignChecker object. The block defines a bool parameter that determines
// whether to create a v1 or v2 activation object. It returns nullptr for useV2 in
// a build without CEL v2.
using ActivationCallbackBlock =
    std::unique_ptr<::google::api::expr::runtime::BaseActivation> (^)(bool useV2);

///
///  Creates SNTCachedDecision objects from a SNTFileInfo object or a file path. Decisions are based
///  on any existing rules for that specific binary, its signing certificate and the operating mode
///  of santad.
///
@interface SNTPolicyProcessor : NSObject

///
///  @param ruleTable The rule table to be used for every decision
///  @param entitlementsFilter The entitlements filter to be used for filtering entitlements
///
- (nullable instancetype)initWithRuleTable:(nonnull SNTRuleTable*)ruleTable
                        entitlementsFilter:
                            (std::shared_ptr<santa::EntitlementsFilter>)entitlementsFilter;

///
///  Convenience initializer. Will obtain the teamID and construct the signingID
///  identifier if able.
///
///  IMPORTANT: The lifetimes of arguments to `entitlementsFilterCallback` are
///  only guaranteed for the duration of the call to the block. Do not perform
///  any async processing without extending their lifetimes.
///
- (nonnull SNTCachedDecision*)decisionForFileInfo:(nonnull SNTFileInfo*)fileInfo
                                    targetProcess:(nonnull const es_process_t*)targetProc
                                     imageCPUType:(cpu_type_t)imageCPUType
                                      configState:(nonnull SNTConfigState*)configState
                               activationCallback:
                                   (nullable ActivationCallbackBlock)activationCallback
                                   cachedDecision:(nullable SNTCachedDecision*)existingDecision;

///
/// Updates a decision for a given file and agent configuration.
///
/// Returns YES if the decision requires no futher processing NO otherwise.
- (BOOL)decision:(nonnull SNTCachedDecision*)cd
                     forRule:(nonnull SNTRule*)rule
         withTransitiveRules:(BOOL)transitive
                  failClosed:(BOOL)failClosed
    andCELActivationCallback:(nullable ActivationCallbackBlock)activationCallback;

///
/// YES if transitive rules are enabled and the rule that now governs `cd`'s
/// identifiers is the transitive rule for its SHA-256. Any other governing rule
/// gives NO, including an allow rule of another state or type.
///
- (BOOL)transitiveRuleAllowsDecision:(nonnull SNTCachedDecision*)cd;

@end
