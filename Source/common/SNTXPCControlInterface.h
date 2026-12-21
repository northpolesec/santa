/// Copyright 2015 Google Inc. All rights reserved.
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

#import "Source/common/SNTConfigBundle.h"
#import "Source/common/SNTFileAccessRule.h"
#import "Source/common/SNTKillCommand.h"
#import "Source/common/SNTNetworkFlowRule.h"
#import "Source/common/SNTRule.h"
#import "Source/common/SNTRuleIdentifiers.h"
#import "Source/common/SNTSignal.h"
#import "Source/common/SNTXPCUnprivilegedControlInterface.h"
#import "Source/common/ne/SNTNetworkExtensionSettings.h"

@class SNDNetworkFlowDecision;
@class SNDProcessFlows;
@class SNTStoredEvent;
@class SNTStoredSignalReport;

///
///  Protocol implemented by santad and utilized by santactl (privileged operations)
///
@protocol SNTDaemonControlXPC <SNTUnprivilegedDaemonControlXPC>

///
///  Cache ops
///
- (void)flushCache:(void (^)(BOOL))reply;

///
///  Database ops
///
typedef NS_ENUM(NSInteger, SNTRuleAddSource) {
  SNTRuleAddSourceSyncService,
  SNTRuleAddSourceSantactl,
};
- (void)databaseRuleAddExecutionRules:(NSArray<SNTRule*>*)executionRules
                      fileAccessRules:(NSArray<SNTFileAccessRule*>*)fileAccessRules
                     networkFlowRules:(NSArray<SNTNetworkFlowRule*>*)networkFlowRules
                              signals:(NSArray<SNTSignal*>*)signals
                          ruleCleanup:(SNTRuleCleanup)cleanupType
                               source:(SNTRuleAddSource)source
                                reply:(void (^)(BOOL, NSArray<NSError*>* error))reply;
- (void)databaseEventsPending:(void (^)(NSArray<SNTStoredEvent*>* events))reply;
- (void)databaseRemoveEventsWithIDs:(NSArray*)ids;
- (void)databaseSignalReportsPending:(void (^)(NSArray<SNTStoredSignalReport*>* reports))reply;
- (void)databaseRemoveSignalReportsWithIDs:(NSArray*)ids;
- (void)retrieveAllExecutionRules:(void (^)(NSArray<SNTRule*>* rules, NSError* error))reply;
- (void)retrieveAllFileAccessRules:
    (void (^)(NSDictionary<NSString*, NSDictionary*>* fileAccessRules, NSError* error))reply;

///
///  Config ops
///
- (void)updateSyncSettings:(SNTConfigBundle*)result reply:(void (^)(void))reply;

///
///  The effective ExecutableIntegrityPolicy, reported to the sync server. Privileged only: it
///  describes the host's enforcement posture, which is not shown to local users.
///
- (void)executableIntegrityPolicy:(void (^)(SNTExecutableIntegrityPolicy))reply;

///
///  Syncd Ops
///
- (void)postRuleSyncNotificationForApplication:(NSString*)app reply:(void (^)(void))reply;

///
/// Command ops
///
- (void)killProcesses:(SNTKillRequest*)killRequest reply:(void (^)(SNTKillResponse*))reply;

///
///  Upload the binary named in serializedRequest to the workshop bucket via Sleigh.
///  reply receives the serialized response.
///
- (void)uploadBinary:(NSData*)serializedRequest reply:(void (^)(NSData* serializedResponse))reply;

///
///  Run a Sleigh package-inventory scan described by serializedRequest. reply
///  receives the serialized response.
///
- (void)runPackageInventory:(NSData*)serializedRequest
                      reply:(void (^)(NSData* serializedResponse))reply;

///
///  Run a Sleigh AI account inventory scan described by serializedRequest. reply
///  receives the serialized response.
///
- (void)runAIAccountInventory:(NSData*)serializedRequest
                        reply:(void (^)(NSData* serializedResponse))reply;

///
///  Run a Sleigh AI session scan described by serializedRequest. reply
///  receives the serialized response.
///
- (void)runAISessionScan:(NSData*)serializedRequest
                   reply:(void (^)(NSData* serializedResponse))reply;

///
///  Delete the files that serializedRequest names, through Sleigh. reply
///  receives the serialized response.
///
- (void)deleteFiles:(NSData*)serializedRequest reply:(void (^)(NSData* serializedResponse))reply;

///
/// Control Ops
///
- (void)installSantaApp:(NSString*)appPath reply:(void (^)(BOOL))reply;

///
/// Network Extension Ops
///
- (void)installNetworkExtension:(void (^)(BOOL))reply;

- (void)registerNetworkExtensionWithProtocolVersion:(NSString*)protocolVersion
                                              reply:(void (^)(SNTNetworkExtensionSettings* settings,
                                                              NSString* santaProtocolVersion,
                                                              NSError* error))reply;

- (void)reportNetworkFlows:(NSArray<SNDProcessFlows*>*)processFlows
               windowStart:(NSDate*)windowStart
                 windowEnd:(NSDate*)windowEnd
                     reply:(void (^)(void))reply;

- (void)reportNetworkFlowDecisions:(NSArray<SNDNetworkFlowDecision*>*)decisions
                             reply:(void (^)(void))reply;

@end

@interface SNTXPCControlInterface : NSObject

///
///  Returns the MachService ID for this service.
///
+ (NSString*)serviceID;

///
///  Returns the Santa Endpoint Security SystemExtension bundle ID.
///
+ (NSString*)santaExtensionBundleID;

///
///  Returns the Santa Network Extension (santanetd) bundle ID.
///
+ (NSString*)santanetdExtensionBundleID;

///
///  Returns an initialized NSXPCInterface for the SNTUnprivilegedDaemonControlXPC protocol.
///  Ensures any methods that accept custom classes as arguments are set-up before returning
///
+ (NSXPCInterface*)controlInterface;

///
///  Retrieve a pre-configured MOLXPCConnection for communicating with santad.
///  Connections just needs any handlers set and then can be resumed and used.
///
+ (MOLXPCConnection*)configuredConnection;

@end
