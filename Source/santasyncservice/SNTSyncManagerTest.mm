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

#import <OCMock/OCMock.h>
#import <XCTest/XCTest.h>
#import <dispatch/dispatch.h>

#import "Source/common/MOLXPCConnection.h"
#import "Source/common/SNTConfigurator.h"
#import "Source/common/SNTSyncConstants.h"
#import "Source/common/SNTXPCControlInterface.h"
#import "Source/santasyncservice/SNTPushClientFCM.h"
#import "Source/santasyncservice/SNTPushNotifications.h"
#import "Source/santasyncservice/SNTSyncManager.h"
#import "Source/santasyncservice/SNTSyncPreflight.h"
#import "Source/santasyncservice/SNTSyncState.h"
#import "Source/santasyncservice/SyncV2.h"

// Test category to access private properties for testing
@interface SNTSyncManager (TestAccess)
@property(nonatomic) dispatch_source_t fullSyncTimer;
@property(nonatomic) dispatch_source_t ruleSyncTimer;
@property NSUInteger persistedFullSyncInterval;
@property(nonatomic) BOOL reachable;
@property(nonatomic) BOOL hasInitialPathState;
@property id<SNTPushNotificationsClientDelegate> pushNotifications;
- (void)rescheduleTimerQueue:(dispatch_source_t)timerQueue secondsFromNow:(uint64_t)seconds;
- (dispatch_source_t)createSyncTimerWithBlock:(void (^)(void))block;
- (void)handlePathReachable:(BOOL)reachable;
- (SNTSyncState*)createSyncStateWithStatus:(SNTSyncStatusType*)status;
@end

// The sync version the manager must choose when the daemon replies `daemonReply`
// to isSyncV2Enabled:. A build without sync v2 always uses v1.
static BOOL ExpectedIsSyncV2(BOOL daemonReply) {
#ifdef SANTA_FORCE_SYNC_V2
  return santa::syncv2::Supported();
#else
  return daemonReply && santa::syncv2::Supported();
#endif
}

@interface SNTSyncManagerTest : XCTestCase
@end

@implementation SNTSyncManagerTest

#pragma mark - Test Timer Creation and Management

- (void)testTimersAreCreatedOnInitialization {
  // Verify that both timers are created when SNTSyncManager is initialized
  id mockConnection = OCMClassMock([MOLXPCConnection class]);
  SNTSyncManager* syncManager = [[SNTSyncManager alloc] initWithDaemonConnection:mockConnection];

  XCTAssertNotNil(syncManager.fullSyncTimer, @"fullSyncTimer should be created on initialization");
  XCTAssertNotNil(syncManager.ruleSyncTimer, @"ruleSyncTimer should be created on initialization");
}

- (void)testFullSyncTimerIsNotNil {
  // Verify fullSyncTimer is created and not nil
  id mockConnection = OCMClassMock([MOLXPCConnection class]);
  SNTSyncManager* syncManager = [[SNTSyncManager alloc] initWithDaemonConnection:mockConnection];

  dispatch_source_t fullTimer = syncManager.fullSyncTimer;
  XCTAssertNotNil(fullTimer, @"fullSyncTimer must not be nil");
}

- (void)testRuleSyncTimerIsNotNil {
  // Verify ruleSyncTimer is created and not nil
  id mockConnection = OCMClassMock([MOLXPCConnection class]);
  SNTSyncManager* syncManager = [[SNTSyncManager alloc] initWithDaemonConnection:mockConnection];

  dispatch_source_t ruleTimer = syncManager.ruleSyncTimer;
  XCTAssertNotNil(ruleTimer, @"ruleSyncTimer must not be nil");
}

- (void)testRescheduleTimerQueueWithValidInterval {
  // Test that rescheduleTimerQueue correctly sets timer intervals
  id mockConnection = OCMClassMock([MOLXPCConnection class]);
  SNTSyncManager* syncManager = [[SNTSyncManager alloc] initWithDaemonConnection:mockConnection];

  // Create a test timer
  dispatch_source_t testTimer = [syncManager createSyncTimerWithBlock:^{
      // Timer block - would execute when timer fires
  }];

  XCTAssertNotNil(testTimer, @"Test timer should be created");

  // Reschedule the timer for 1 second from now
  [syncManager rescheduleTimerQueue:testTimer secondsFromNow:1];

  // Verify timer is still valid (not nil)
  XCTAssertNotNil(testTimer, @"Timer should remain valid after rescheduling");

  // Clean up
  dispatch_source_cancel(testTimer);
}

- (void)testRescheduleTimerQueueWithZeroInterval {
  // Test rescheduling with zero interval (immediate)
  id mockConnection = OCMClassMock([MOLXPCConnection class]);
  SNTSyncManager* syncManager = [[SNTSyncManager alloc] initWithDaemonConnection:mockConnection];

  dispatch_source_t testTimer = [syncManager createSyncTimerWithBlock:^{
  }];
  XCTAssertNotNil(testTimer, @"Test timer should be created");

  // Reschedule with zero seconds
  [syncManager rescheduleTimerQueue:testTimer secondsFromNow:0];

  XCTAssertNotNil(testTimer, @"Timer should remain valid");

  // Clean up
  dispatch_source_cancel(testTimer);
}

- (void)testRescheduleTimerQueueWithLargeInterval {
  // Test rescheduling with a large interval
  id mockConnection = OCMClassMock([MOLXPCConnection class]);
  SNTSyncManager* syncManager = [[SNTSyncManager alloc] initWithDaemonConnection:mockConnection];

  dispatch_source_t testTimer = [syncManager createSyncTimerWithBlock:^{
  }];
  XCTAssertNotNil(testTimer, @"Test timer should be created");

  // Reschedule with a large interval (24 hours = 86400 seconds)
  uint64_t largeInterval = 86400;
  [syncManager rescheduleTimerQueue:testTimer secondsFromNow:largeInterval];

  XCTAssertNotNil(testTimer, @"Timer should remain valid with large interval");

  // Clean up
  dispatch_source_cancel(testTimer);
}

- (void)testCreateSyncTimerWithBlock {
  // Test that createSyncTimerWithBlock creates a valid timer
  id mockConnection = OCMClassMock([MOLXPCConnection class]);
  SNTSyncManager* syncManager = [[SNTSyncManager alloc] initWithDaemonConnection:mockConnection];

  dispatch_source_t timer = [syncManager createSyncTimerWithBlock:^{
      // Timer block - would execute when timer fires
  }];

  XCTAssertNotNil(timer, @"Timer should be created");

  // Clean up
  dispatch_source_cancel(timer);
}

- (void)testCreateSyncTimerDoesNotFireImmediately {
  // Verify that a newly created timer does not fire until explicitly scheduled.
  // This prevents a race with the initial syncSecondsFromNow:15 call.
  id mockConnection = OCMClassMock([MOLXPCConnection class]);
  SNTSyncManager* syncManager = [[SNTSyncManager alloc] initWithDaemonConnection:mockConnection];

  __block BOOL blockFired = NO;
  dispatch_source_t timer = [syncManager createSyncTimerWithBlock:^{
    blockFired = YES;
  }];

  XCTAssertNotNil(timer, @"Timer should be created");

  // Wait 100ms — more than enough for an unguarded timer to fire
  dispatch_semaphore_t sema = dispatch_semaphore_create(0);
  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC),
                 dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                   dispatch_semaphore_signal(sema);
                 });
  dispatch_semaphore_wait(sema, DISPATCH_TIME_FOREVER);

  XCTAssertFalse(blockFired, @"Timer block should not fire until explicitly scheduled");

  // Clean up
  dispatch_source_cancel(timer);
}

- (void)testTimerReschedulingAfterIntervalChange {
  // Test that timers are properly rescheduled when intervals change
  // This verifies the integration between interval updates and timer rescheduling
  id mockConnection = OCMClassMock([MOLXPCConnection class]);
  SNTSyncManager* syncManager = [[SNTSyncManager alloc] initWithDaemonConnection:mockConnection];

  // Verify initial timer state
  dispatch_source_t initialFullTimer = syncManager.fullSyncTimer;
  XCTAssertNotNil(initialFullTimer, @"fullSyncTimer should exist");

  // Reschedule the timer (simulating what happens when interval changes)
  uint64_t newInterval = 3600;  // 1 hour
  [syncManager rescheduleTimerQueue:initialFullTimer secondsFromNow:newInterval];

  // Verify timer is still valid
  XCTAssertNotNil(initialFullTimer, @"Timer should remain valid after rescheduling");
}

- (void)testInitReadsPersistedFullSyncIntervalFromDaemon {
  // Verify that initWithDaemonConnection: reads the persisted full sync interval
  // from the daemon via XPC and stores it as a fallback.
  id mockConnection = OCMClassMock([MOLXPCConnection class]);
  id mockRop = OCMProtocolMock(@protocol(SNTDaemonControlXPC));
  OCMStub([mockConnection synchronousRemoteObjectProxy]).andReturn(mockRop);

  OCMStub([mockRop fullSyncInterval:OCMOCK_ANY]).andDo(^(NSInvocation* inv) {
    void (^block)(NSUInteger);
    [inv getArgument:&block atIndex:2];
    block(3600);
  });

  SNTSyncManager* sm = [[SNTSyncManager alloc] initWithDaemonConnection:mockConnection];

  XCTAssertEqual(sm.persistedFullSyncInterval, 3600);
}

- (void)testInitUsesDefaultWhenDaemonConnectionIsNil {
  // When the daemon connection is nil (e.g. during testing), XPC calls are
  // no-ops (messages to nil). The persisted value should stay at the default.
  SNTSyncManager* sm = [[SNTSyncManager alloc] initWithDaemonConnection:nil];

  XCTAssertEqual(sm.persistedFullSyncInterval, kDefaultFullSyncInterval);
}

#pragma mark - Sync version

// Returns a configurator class mock with the settings a sync state needs. Call
// stopMocking on it when done.
- (id)mockConfiguratorForSyncBaseURL:(NSString*)syncBaseURL {
  id config = OCMClassMock([SNTConfigurator class]);
  OCMStub([config configurator]).andReturn(config);
  OCMStub([config syncBaseURL]).andReturn([NSURL URLWithString:syncBaseURL]);
  OCMStub([config machineID]).andReturn(@"50C7E1EB-2EF5-42D4-A084-A7966FC45A95");
  return config;
}

- (SNTSyncState*)syncStateWithBaseURL:(NSString*)syncBaseURL
                          daemonReply:(BOOL)daemonReply
                               status:(SNTSyncStatusType*)status {
  id config = [self mockConfiguratorForSyncBaseURL:syncBaseURL];
  id conn = OCMClassMock([MOLXPCConnection class]);
  id rop = OCMProtocolMock(@protocol(SNTDaemonControlXPC));
  OCMStub([conn synchronousRemoteObjectProxy]).andReturn(rop);
  OCMStub([rop isSyncV2Enabled:OCMOCK_ANY]).andDo(^(NSInvocation* inv) {
    void (^block)(BOOL);
    [inv getArgument:&block atIndex:2];
    block(daemonReply);
  });

  SNTSyncManager* sm = [[SNTSyncManager alloc] initWithDaemonConnection:conn];
  SNTSyncState* syncState = [sm createSyncStateWithStatus:status];
  [config stopMocking];
  return syncState;
}

- (BOOL)syncStateIsSyncV2WithDaemonReply:(BOOL)daemonReply {
  SNTSyncState* syncState = [self syncStateWithBaseURL:@"https://sync.example.com/"
                                           daemonReply:daemonReply
                                                status:NULL];
  XCTAssertNotNil(syncState);
  return syncState.isSyncV2;
}

- (void)testSyncStateUsesSyncV2WhenDaemonEnablesIt {
  XCTAssertEqual([self syncStateIsSyncV2WithDaemonReply:YES], ExpectedIsSyncV2(YES));
}

- (void)testSyncStateUsesSyncV1WhenDaemonDisablesIt {
  XCTAssertEqual([self syncStateIsSyncV2WithDaemonReply:NO], ExpectedIsSyncV2(NO));
}

- (void)testSyncStateForPinnedDomainNeedsSyncV2 {
  SNTSyncStatusType status = SNTSyncStatusTypeUnknown;
  SNTSyncState* syncState = [self syncStateWithBaseURL:@"https://example.workshop.cloud/"
                                           daemonReply:YES
                                                status:&status];
  if (santa::syncv2::Supported()) {
    XCTAssertNotNil(syncState);
    XCTAssertTrue(syncState.isSyncV2);
    XCTAssertEqual(status, SNTSyncStatusTypeUnknown);
  } else {
    XCTAssertNil(syncState);
    XCTAssertEqual(status, SNTSyncStatusTypeSyncV2Unsupported);
  }
}

// Runs a v1 preflight with santad enabling sync v2. A response with a push token chain starts the
// upgrade when the build supports it.
- (SNTSyncState*)runUpgradingPreflightRequesting:(SNTSyncType)requestSyncType
                                        response:(NSString*)json {
  id config = [self mockConfiguratorForSyncBaseURL:@"https://sync.example.com/"];

  SNTSyncState* syncState = [[SNTSyncState alloc] init];
  syncState.syncBaseURL = [NSURL URLWithString:@"https://sync.example.com/"];
  syncState.machineID = @"50C7E1EB-2EF5-42D4-A084-A7966FC45A95";
  syncState.isSyncV2 = NO;

  syncState.daemonConn = OCMClassMock([MOLXPCConnection class]);
  id rop = OCMProtocolMock(@protocol(SNTDaemonControlXPC));
  OCMStub([syncState.daemonConn synchronousRemoteObjectProxy]).andReturn(rop);
  OCMStub([syncState.daemonConn remoteObjectProxy]).andReturn(rop);
  OCMStub([rop syncTypeRequired:([OCMArg invokeBlockWithArgs:OCMOCK_VALUE(requestSyncType), nil])]);
  OCMStub([rop isSyncV2Enabled:([OCMArg invokeBlockWithArgs:@YES, nil])]);
  // The v2 preflight waits for this reply, so answer it at once.
  OCMStub([rop networkExtensionLoadedBundleVersionInfo:([OCMArg invokeBlockWithArgs:@{}, nil])]);

  NSData* body = [json dataUsingEncoding:NSUTF8StringEncoding];
  NSHTTPURLResponse* resp = [[NSHTTPURLResponse alloc] initWithURL:syncState.syncBaseURL
                                                        statusCode:200
                                                       HTTPVersion:@"HTTP/1.1"
                                                      headerFields:nil];
  syncState.session = OCMClassMock([NSURLSession class]);
  OCMStub([syncState.session
      dataTaskWithRequest:OCMOCK_ANY
        completionHandler:([OCMArg invokeBlockWithArgs:body, resp, [NSNull null], nil])]);

  XCTAssertTrue([[[SNTSyncPreflight alloc] initWithState:syncState] sync]);

  [config stopMocking];
  return syncState;
}

- (void)testPreflightUpgradesToSyncV2OnlyWhenSupported {
  SNTSyncState* syncState =
      [self runUpgradingPreflightRequesting:SNTSyncTypeNormal
                                   response:@"{\"push_issuer_token\": \"issuer-jwt\", "
                                            @"\"push_token\": \"push-jwt\"}"];
  XCTAssertEqual(syncState.isSyncV2, santa::syncv2::Supported());
}

- (void)testPreflightUpgradeKeepsCleanAllRequest {
  SNTSyncState* syncState =
      [self runUpgradingPreflightRequesting:SNTSyncTypeCleanAll
                                   response:@"{\"push_issuer_token\": \"issuer-jwt\", "
                                            @"\"push_token\": \"push-jwt\", "
                                            @"\"sync_type\": \"CLEAN\"}"];
  XCTAssertEqual(syncState.isSyncV2, santa::syncv2::Supported());
  XCTAssertEqual(syncState.syncType, SNTSyncTypeCleanAll);
}

#pragma mark - Push client

- (void)testPushNotificationStatusIsNATSForAnyClientButFCM {
  SNTSyncManager* sm = [[SNTSyncManager alloc] initWithDaemonConnection:nil];
  __block SNTPushNotificationStatus status = SNTPushNotificationStatusUnknown;

  id<SNTPushNotificationsClientDelegate> client =
      OCMProtocolMock(@protocol(SNTPushNotificationsClientDelegate));
  OCMStub([client isConnected]).andReturn(YES);
  sm.pushNotifications = client;
  [sm pushNotificationStatus:^(SNTPushNotificationStatus s) {
    status = s;
  }];
  XCTAssertEqual(status, SNTPushNotificationStatusConnectedNATS);

  id fcm = OCMClassMock([SNTPushClientFCM class]);
  OCMStub([fcm isConnected]).andReturn(YES);
  sm.pushNotifications = fcm;
  [sm pushNotificationStatus:^(SNTPushNotificationStatus s) {
    status = s;
  }];
  XCTAssertEqual(status, SNTPushNotificationStatusConnected);
  [fcm stopMocking];
}

- (void)testPushNotificationServerAddressOnlyForClientsOtherThanFCM {
  SNTSyncManager* sm = [[SNTSyncManager alloc] initWithDaemonConnection:nil];
  __block NSString* address = @"unset";

  id<SNTPushNotificationsClientDelegate> client =
      OCMProtocolMock(@protocol(SNTPushNotificationsClientDelegate));
  OCMStub([client isConnected]).andReturn(YES);
  OCMStub([client pushServer]).andReturn(@"push.example.com");
  sm.pushNotifications = client;
  [sm pushNotificationServerAddress:^(NSString* a) {
    address = a;
  }];
  XCTAssertEqualObjects(address, @"push.example.com");

  id fcm = OCMClassMock([SNTPushClientFCM class]);
  OCMStub([fcm isConnected]).andReturn(YES);
  sm.pushNotifications = fcm;
  [sm pushNotificationServerAddress:^(NSString* a) {
    address = a;
  }];
  XCTAssertNil(address);
  [fcm stopMocking];
}

#pragma mark - Reachability

- (void)testReachabilityBaselineSatisfiedDoesNotTriggerSync {
  // Reachability is armed after a failure. If the host is already online, the
  // monitor's first (baseline) update is "satisfied" — this must NOT be treated
  // as a down->up transition and must not trigger a sync (PR #970 regression:
  // an immediate, backoff-free retry loop).
  id mockConnection = OCMClassMock([MOLXPCConnection class]);
  SNTSyncManager* sm = [[SNTSyncManager alloc] initWithDaemonConnection:mockConnection];
  id syncManagerMock = OCMPartialMock(sm);
  OCMReject([(SNTSyncManager*)syncManagerMock sync]);

  [sm handlePathReachable:YES];

  XCTAssertTrue(sm.hasInitialPathState, @"Baseline update should be recorded");
  XCTAssertTrue(sm.reachable, @"Baseline state should reflect the reported path");
  [syncManagerMock stopMocking];
}

- (void)testReachabilityDownToUpTransitionTriggersSync {
  // Host offline at arming time (baseline "unsatisfied"), then comes back online.
  // The down->up transition should trigger exactly one sync.
  id mockConnection = OCMClassMock([MOLXPCConnection class]);
  SNTSyncManager* sm = [[SNTSyncManager alloc] initWithDaemonConnection:mockConnection];
  id syncManagerMock = OCMPartialMock(sm);
  OCMExpect([(SNTSyncManager*)syncManagerMock sync]);

  [sm handlePathReachable:NO];   // baseline: offline
  [sm handlePathReachable:YES];  // network restored

  OCMVerify([(SNTSyncManager*)syncManagerMock sync]);
  [syncManagerMock stopMocking];
}

- (void)testReachabilityStaySatisfiedDoesNotTriggerSync {
  // Baseline online followed by another "satisfied" update (e.g. an interface
  // change) is not a down->up transition and must not trigger a sync.
  id mockConnection = OCMClassMock([MOLXPCConnection class]);
  SNTSyncManager* sm = [[SNTSyncManager alloc] initWithDaemonConnection:mockConnection];
  id syncManagerMock = OCMPartialMock(sm);
  OCMReject([(SNTSyncManager*)syncManagerMock sync]);

  [sm handlePathReachable:YES];  // baseline: online
  [sm handlePathReachable:YES];  // still online

  [syncManagerMock stopMocking];
}

@end
