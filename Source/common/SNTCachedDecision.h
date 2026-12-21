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

#import <EndpointSecurity/EndpointSecurity.h>
#import <Foundation/Foundation.h>

#import "Source/common/SNTCommonEnums.h"
#import "Source/common/SantaVnode.h"

#include "Source/common/cel/Annotation.h"

@class MOLCertificate;

///
///  Store information about executions from decision making for later logging.
///
@interface SNTCachedDecision : NSObject <NSCopying>

- (instancetype)init;
- (instancetype)initWithEndpointSecurityFile:(const es_file_t*)esFile;
- (instancetype)initWithVnode:(SantaVnode)vnode NS_DESIGNATED_INITIALIZER;

/// Creates a new decision seeded with only the identity fields (SHA-256, code
/// signature, signing IDs, entitlements) from a previously computed decision.
/// All evaluation-output fields (decision, cacheable, customMsg, etc.) start
/// at their defaults so that a fresh policy evaluation is not polluted by
/// stale state from the prior run.
- (instancetype)initWithCachedIdentity:(SNTCachedDecision*)previous;

@property SantaVnode vnodeId;
@property SNTEventState decision;
@property SNTClientMode decisionClientMode;
@property BOOL decisionTemporaryMonitorMode;
@property NSString* decisionExtra;
@property NSString* sha256;

@property NSString* certSHA256;
@property NSString* certCommonName;
@property NSArray<MOLCertificate*>* certChain;
@property NSString* teamID;
@property NSString* signingID;
/// The signing ID, without the TeamID or "platform" prefix that signingID carries.
@property NSString* rawSigningID;
@property NSString* cdhash;
@property NSDictionary* entitlements;
@property NSDictionary* rawEntitlements;
@property BOOL entitlementsFiltered;
@property BOOL platformBinary;
@property uint32_t codesigningFlags;
@property SNTSigningStatus signingStatus;
@property NSDate* secureSigningTime;
@property NSDate* signingTime;

/// The OSStatus returned by static code signature validation for this identity,
/// or nil if validation has not run yet.
@property NSNumber* codesignValidationStatus;

@property NSString* quarantineURL;

@property NSString* customMsg;
@property NSString* customURL;
@property NSString* eventDetailButtonText;
@property BOOL silentBlockGUI;
@property BOOL silentBlockTTY;
@property BOOL seatbeltRequired;

@property BOOL staticRule;

@property int64_t ruleId;

/// YES when the identity fields on this decision were derived from a file that
/// could not be confirmed to be the one the event described. Readers that use a
/// cached decision as an input to a later decision, rather than as a record of
/// a past one, must not trust the identity fields when this is set.
@property BOOL identityMismatched;

/// YES when identity could not be confirmed exactly but the signing vendor matched the
/// kernel's (the vendor match). Implies identityMismatched, not conversely: Report and
/// Ignore let vendor-unmatched reads reach evaluation too. Copied to the stored event.
@property BOOL identityVendorMatched;

@property BOOL cacheable;
@property BOOL holdAndAsk;
/// Applied only when this execution proceeds.
@property santa::cel::PendingAnnotations pendingAnnotations;
@property BOOL silentAuthorization;
@property NSNumber* authCooldownMinutes;  // nil = no caching (prompt every time)

/// How the user must authorize a held execution. Only meaningful when
/// holdAndAsk is set. Standalone mode holds leave this at Touch ID.
@property SNTAuthorizationMethod authorizationMethod;

/// YES while this execution is held waiting for a transitive rule, until the
/// hold has logged it. The compiler controller does not replace a held
/// decision, which the hold's log reads from the decision cache.
@property BOOL heldForTransitiveRule;

/// Set when the matching rule's policy_for_range() evaluated in-window with a
/// kill_on_expiry() policy: the executions recorded under the rule are quit at
/// timedRuleKillDeadline, warned at timedRuleKillNotifyAt, and a nil deadline
/// means no kill was asked for. The entry is recorded only once the execution is
/// known to be allowed.
@property NSDate* timedRuleKillDeadline;
@property NSDate* timedRuleKillNotifyAt;
@property SNTRuleType timedRuleKillRuleType;
@property NSString* timedRuleKillIdentifier;
@property NSArray<NSNumber*>* timedRuleKillWindowDays;
@property NSString* timedRuleKillWindowStart;
@property NSString* timedRuleKillWindowEnd;
@property NSString* timedRuleKillWindowZone;

/// YES if the matching CEL rule returned AUDIT. The execution itself is
/// allowed (the decision is set to the underlying allow event state, e.g.
/// SNTEventStateAllowBinary or SNTEventStateAllowCELFallback) but the event
/// is logged and uploaded with this flag set so audit-only matches can be
/// distinguished from regular allow decisions on the server.
@property BOOL auditReturn;

@end
