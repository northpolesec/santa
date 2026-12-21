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

#import <Foundation/Foundation.h>

#import "Source/common/SNTCommonEnums.h"

@class SNTCELFallbackRule;
@class SNTProcessAnnotator;
@class SNTExportConfiguration;
@class SNTModeTransition;
@class SNTSyncNetworkExtensionSettings;
@class SNTTemporaryAdminPolicy;

@interface SNTConfigBundle : NSObject <NSSecureCoding>

/// If the value for the backing property was set, the given block will be called.
- (void)clientMode:(void (^)(SNTClientMode))block;
- (void)executableIntegrityPolicy:(void (^)(SNTExecutableIntegrityPolicy))block;
- (void)disableExecutableIntegrityRecheck:(void (^)(SNTSyncedBool))block;
- (void)syncType:(void (^)(SNTSyncType))block;
- (void)allowlistRegex:(void (^)(NSString*))block;
- (void)blocklistRegex:(void (^)(NSString*))block;
- (void)removableMediaAction:(void (^)(NSString*))block;
- (void)removableMediaRemountFlags:(void (^)(NSArray<NSString*>*))block;
- (void)encryptedRemovableMediaAction:(void (^)(NSString*))block;
- (void)encryptedRemovableMediaRemountFlags:(void (^)(NSArray<NSString*>*))block;
- (void)blockNetworkMount:(void (^)(BOOL))block;
- (void)bannedNetworkMountBlockMessage:(void (^)(NSString*))block;
- (void)allowedNetworkMountHosts:(void (^)(NSArray<NSString*>*))block;
- (void)bannedBlockMessage:(void (^)(NSString*))block;
- (void)unknownBlockMessage:(void (^)(NSString*))block;
- (void)bannedUSBBlockMessage:(void (^)(NSString*))block;
- (void)remountUSBBlockMessage:(void (^)(NSString*))block;
- (void)enableBundles:(void (^)(BOOL))block;
- (void)enableTransitiveRules:(void (^)(BOOL))block;
- (void)enableAllEventUpload:(void (^)(BOOL))block;
- (void)disableUnknownEventUpload:(void (^)(BOOL))block;
- (void)overrideFileAccessAction:(void (^)(NSString*))block;
- (void)exportConfiguration:(void (^)(SNTExportConfiguration*))block;
- (void)fullSyncLastSuccess:(void (^)(NSDate*))block;
- (void)ruleSyncLastSuccess:(void (^)(NSDate*))block;
- (void)modeTransition:(void (^)(SNTModeTransition*))block;
- (void)temporaryAdminPolicy:(void (^)(SNTTemporaryAdminPolicy*))block;
- (void)eventDetailURL:(void (^)(NSString*))block;
- (void)eventDetailText:(void (^)(NSString*))block;
- (void)fileAccessEventDetailURL:(void (^)(NSString*))block;
- (void)fileAccessEventDetailText:(void (^)(NSString*))block;
- (void)enableNotificationSilences:(void (^)(BOOL))block;
- (void)networkExtensionSettings:(void (^)(SNTSyncNetworkExtensionSettings*))block;
/// Set only by PostflightConfigBundle. Signals the daemon that a sync just
/// completed and it should reconcile santanetd's settings + rules.
- (void)reconcileNetworkExtension:(void (^)(BOOL))block;
- (void)pushTokenChain:(void (^)(NSArray<NSString*>*))block;
- (void)telemetryFilterExpressions:(void (^)(NSArray<NSString*>*))block;
- (void)celFallbackRules:(void (^)(NSArray<SNTCELFallbackRule*>*))block;
- (void)processAnnotators:(void (^)(NSArray<SNTProcessAnnotator*>*))block;
- (void)fullSyncInterval:(void (^)(NSUInteger))block;
- (void)pushNotificationsFullSyncInterval:(void (^)(NSUInteger))block;

///
///  When set, signals the daemon to clear persisted sync state before
///  applying the rest of the bundle. Set only by PostflightConfigBundle
///  when the in-flight sync was Clean or CleanAll.
///
- (void)clearSyncStateBeforeApply:(void (^)(BOOL))block;

@end
