load("@rules_apple//apple:macos.bzl", "macos_command_line_application")
load("@rules_cc//cc:defs.bzl", "objc_library")
load("//:helper.bzl", "SANTA_MINIMUM_OS_VERSION", "santa_unit_test")

licenses(["notice"])

objc_library(
    name = "FCM_lib",
    srcs = ["SNTSyncFCM.mm"],
    hdrs = ["SNTSyncFCM.h"],
    sdk_frameworks = ["Network"],
    deps = [
        "//Source/common:MOLAuthenticatingURLSession",
    ],
)

objc_library(
    name = "SNTPushNotifications",
    hdrs = ["SNTPushNotifications.h"],
    visibility = ["//:santa_package_group"],
    deps = [
        "//Source/common:MOLXPCConnection",
    ],
)

objc_library(
    name = "SyncV2",
    hdrs = ["SyncV2.h"],
    visibility = ["//:santa_package_group"],
    deps = ["//Source/common:SNTCommonEnums"],
)

objc_library(
    name = "SNTSyncState",
    srcs = ["SNTSyncState.mm"],
    hdrs = ["SNTSyncState.h"],
    visibility = ["//:santa_package_group"],
    deps = [
        "//Source/common:SNTCommonEnums",
        "//Source/common:SNTExportConfiguration",
        "//Source/common:SNTModeTransition",
        "//Source/common:SNTSignal",
        "//Source/common:SNTTemporaryAdminPolicy",
        "//Source/common/ne:SNTSyncNetworkExtensionSettings",
    ],
)

objc_library(
    name = "SNTSyncConfigBundle",
    srcs = ["SNTSyncConfigBundle.mm"],
    hdrs = ["SNTSyncConfigBundle.h"],
    deps = [
        ":SNTSyncState",
        "//Source/common:SNTCELFallbackRule",
        "//Source/common:SNTConfigBundle",
        "//Source/common:SNTExportConfiguration",
        "//Source/common:SNTModeTransition",
        "//Source/common:SNTTemporaryAdminPolicy",
        "//Source/common/ne:SNTSyncNetworkExtensionSettings",
    ],
)

santa_unit_test(
    name = "SNTSyncConfigBundleTest",
    srcs = ["SNTSyncConfigBundleTest.mm"],
    deps = [
        ":SNTSyncConfigBundle",
        ":SNTSyncState",
        "//Source/common:SNTCELFallbackRule",
        "//Source/common:SNTCommonEnums",
        "//Source/common:SNTConfigBundle",
        "//Source/common:SNTModeTransition",
        "//Source/common:SNTProcessAnnotator",
        "//Source/common:SNTTemporaryAdminPolicy",
        "//Source/common/ne:SNTSyncNetworkExtensionSettings",
    ],
)

# This setting is used to enable storing all sync requests as JSON files on disk.
# This can be useful for debugging purposes.
config_setting(
    name = "store_json_uploads",
    values = {"define": "SANTA_STORE_SYNC_JSON=1"},
)

objc_library(
    name = "SNTSyncLogging",
    srcs = ["SNTSyncLogging.mm"],
    hdrs = ["SNTSyncLogging.h"],
    visibility = ["//:santa_package_group"],
    deps = [
        ":broadcaster_lib",
        "//Source/common:SNTLogging",
    ],
)

objc_library(
    name = "SNTSyncStage",
    srcs = ["SNTSyncStage.mm"],
    hdrs = ["SNTSyncStage.h"],
    defines = select({
        ":store_json_uploads": ["SANTA_STORE_SYNC_JSON"],
        "//conditions:default": [],
    }),
    visibility = ["//:santa_package_group"],
    deps = [
        ":SNTSyncLogging",
        ":SNTSyncState",
        "//Source/common:MOLXPCConnection",
        "//Source/common:NSData+Zlib",
        "//Source/common:SNTCommonEnums",
        "//Source/common:SNTConfigurator",
        "//Source/common:SNTError",
        "//Source/common:SNTLogging",
        "//Source/common:SNTSyncConstants",
        "//Source/common:SNTXPCControlInterface",
        "//Source/common:String",
        "@protobuf//src/google/protobuf/json",
    ],
)

objc_library(
    name = "SNTPushNotificationsTracker",
    srcs = ["SNTPushNotificationsTracker.mm"],
    hdrs = ["SNTPushNotificationsTracker.h"],
    deps = [
        "//Source/common:SNTDeepCopy",
        "//Source/common:SNTLogging",
        "//Source/common:SNTSyncConstants",
    ],
)

objc_library(
    name = "SyncV1",
    hdrs = ["SyncV1.h"],
    visibility = ["//:santa_package_group"],
    deps = [
        "//Source/common:SNTCommonEnums",
        "@northpolesec_protos//sync:v1_cc_proto",
    ],
)

objc_library(
    name = "SNTDownloadedRuleSets",
    srcs = ["SNTDownloadedRuleSets.mm"],
    hdrs = ["SNTDownloadedRuleSets.h"],
)

objc_library(
    name = "SNTSyncRuleDownloadImpl",
    hdrs = [
        "SNTSyncRuleDownload.h",
        "SNTSyncRuleDownloadImpl.h",
    ],
    visibility = ["//:santa_package_group"],
    deps = [
        ":SNTDownloadedRuleSets",
        ":SNTPushNotificationsTracker",
        ":SNTSyncLogging",
        ":SNTSyncStage",
        ":SNTSyncState",
        ":SyncV1",
        "//Source/common:SNTCommonEnums",
        "//Source/common:SNTLogging",
        "//Source/common:SNTRule",
        "//Source/common:SNTSyncConstants",
        "//Source/common:String",
    ],
)

objc_library(
    name = "SNTSyncRuleDownload",
    srcs = ["SNTSyncRuleDownload.mm"],
    deps = [
        ":SNTDownloadedRuleSets",
        ":SNTPushNotificationsTracker",
        ":SNTSyncConfigBundle",
        ":SNTSyncLogging",
        ":SNTSyncRuleDownloadImpl",
        ":SNTSyncState",
        ":SyncV1",
        ":SyncV2",
        "//Source/common:MOLXPCConnection",
        "//Source/common:SNTCommonEnums",
        "//Source/common:SNTSyncConstants",
        "//Source/common:SNTXPCControlInterface",
        "@santa_internal//santasyncservice:SyncV2",
    ],
)

objc_library(
    name = "SNTPushClientFCM",
    srcs = ["SNTPushClientFCM.mm"],
    hdrs = ["SNTPushClientFCM.h"],
    deps = [
        ":FCM_lib",
        ":SNTPushNotifications",
        ":SNTPushNotificationsTracker",
        ":SNTSyncState",
        "//Source/common:SNTConfigurator",
        "//Source/common:SNTLogging",
        "//Source/common:SNTStrengthify",
        "//Source/common:SNTSyncConstants",
    ],
)

objc_library(
    name = "SNTSyncPreflightImpl",
    hdrs = [
        "SNTSyncPreflight.h",
        "SNTSyncPreflightImpl.h",
    ],
    visibility = ["//:santa_package_group"],
    deps = [
        ":SNTSyncConfigBundle",
        ":SNTSyncLogging",
        ":SNTSyncStage",
        ":SNTSyncState",
        ":SyncV1",
        "//Source/common:MOLXPCConnection",
        "//Source/common:SNTCommonEnums",
        "//Source/common:SNTLogging",
        "//Source/common:SNTSIPStatus",
        "//Source/common:SNTSyncConstants",
        "//Source/common:SNTSystemInfo",
        "//Source/common:SNTXPCControlInterface",
        "//Source/common:String",
        "@protobuf//src/google/protobuf/json",
    ],
)

objc_library(
    name = "SNTSyncPreflight",
    srcs = ["SNTSyncPreflight.mm"],
    deps = [
        ":SNTSyncLogging",
        ":SNTSyncPreflightImpl",
        ":SNTSyncState",
        ":SyncV1",
        ":SyncV2",
        "//Source/common:MOLXPCConnection",
        "//Source/common:SNTXPCControlInterface",
        "@santa_internal//santasyncservice:SyncV2",
    ],
)

# Header-only, so that santa_internal can instantiate the stage with its own
# protocol family without depending on the SNTSyncPostflight target.
objc_library(
    name = "SNTSyncPostflightImpl",
    hdrs = [
        "SNTSyncPostflight.h",
        "SNTSyncPostflightImpl.h",
    ],
    visibility = ["//:santa_package_group"],
    deps = [
        ":SNTSyncConfigBundle",
        ":SNTSyncStage",
        ":SNTSyncState",
        ":SyncV1",
        "//Source/common:MOLXPCConnection",
        "//Source/common:SNTLogging",
        "//Source/common:SNTSyncConstants",
        "//Source/common:SNTXPCControlInterface",
        "//Source/common:String",
        "@protobuf//src/google/protobuf/json",
    ],
)

objc_library(
    name = "SNTSyncPostflight",
    srcs = ["SNTSyncPostflight.mm"],
    deps = [
        ":SNTSyncPostflightImpl",
        ":SNTSyncState",
        ":SyncV1",
        ":SyncV2",
        "@santa_internal//santasyncservice:SyncV2",
    ],
)

objc_library(
    name = "SNTSyncEventUploadImpl",
    hdrs = [
        "SNTSyncEventUpload.h",
        "SNTSyncEventUploadImpl.h",
    ],
    visibility = ["//:santa_package_group"],
    deps = [
        ":SNTSyncLogging",
        ":SNTSyncStage",
        ":SNTSyncState",
        ":SyncV1",
        "//Source/common:EncodeEntitlements",
        "//Source/common:MOLCertificate",
        "//Source/common:MOLXPCConnection",
        "//Source/common:SNTCommonEnums",
        "//Source/common:SNTConfigurator",
        "//Source/common:SNTLogging",
        "//Source/common:SNTStoredEvent",
        "//Source/common:SNTStoredExecutionEvent",
        "//Source/common:SNTStoredFileAccessEvent",
        "//Source/common:SNTStoredNetworkFlowEvent",
        "//Source/common:SNTStoredNetworkMountEvent",
        "//Source/common:SNTStoredProcess",
        "//Source/common:SNTStoredTemporaryAdminModeAuditEvent",
        "//Source/common:SNTStoredTemporaryMonitorModeAuditEvent",
        "//Source/common:SNTStoredUSBMountEvent",
        "//Source/common:SNTXPCControlInterface",
        "//Source/common:String",
        "@protobuf//src/google/protobuf/json",
    ],
)

objc_library(
    name = "SNTSyncEventUpload",
    srcs = ["SNTSyncEventUpload.mm"],
    deps = [
        ":SNTSyncEventUploadImpl",
        ":SNTSyncState",
        ":SyncV1",
        ":SyncV2",
        "//Source/common:MOLXPCConnection",
        "//Source/common:SNTXPCControlInterface",
        "@santa_internal//santasyncservice:SyncV2",
    ],
)

objc_library(
    name = "SNTSyncManager",
    srcs = ["SNTSyncManager.mm"],
    hdrs = ["SNTSyncManager.h"],
    sdk_frameworks = ["Network"],
    visibility = ["//:santa_package_group"],
    deps = [
        ":SNTPushClientFCM",
        ":SNTPushNotifications",
        ":SNTSyncConfigBundle",
        ":SNTSyncEventUpload",
        ":SNTSyncLogging",
        ":SNTSyncPostflight",
        ":SNTSyncPreflight",
        ":SNTSyncRuleDownload",
        ":SNTSyncState",
        ":SyncV2",
        "//Source/common:MOLAuthenticatingURLSession",
        "//Source/common:MOLXPCConnection",
        "//Source/common:NKeyTokenValidator",
        "//Source/common:Pinning",
        "//Source/common:SNTConfigurator",
        "//Source/common:SNTLogging",
        "//Source/common:SNTStoredEvent",
        "//Source/common:SNTStoredSignalReport",
        "//Source/common:SNTStrengthify",
        "//Source/common:SNTSyncConstants",
        "//Source/common:SNTXPCBundleServiceInterface",
        "//Source/common:SNTXPCControlInterface",
        "@abseil-cpp//absl/cleanup:cleanup",
        "@santa_internal//santasyncservice:SyncV2",
    ],
)

objc_library(
    name = "sync_lib",
    sdk_dylibs = ["libz"],
    sdk_frameworks = ["Network"],
    deps = [
        ":FCM_lib",
        ":SNTPushClientFCM",
        ":SNTPushNotifications",
        ":SNTPushNotificationsTracker",
        ":SNTSyncConfigBundle",
        ":SNTSyncEventUpload",
        ":SNTSyncLogging",
        ":SNTSyncManager",
        ":SNTSyncPostflight",
        ":SNTSyncPreflight",
        ":SNTSyncRuleDownload",
        ":SNTSyncStage",
        ":SNTSyncState",
        ":broadcaster_lib",
    ],
)

# The sync stage tests, as a library so santa_internal can subclass SNTSyncTest
# and run them again in its own test bundle.
objc_library(
    name = "SNTSyncTestLib",
    testonly = 1,
    srcs = ["SNTSyncTest.mm"],
    hdrs = ["SNTSyncTest.h"],
    data = glob([
        "testdata/*.json",
        "testdata/*.plist",
    ]),
    sdk_dylibs = ["libz"],
    visibility = ["//:santa_package_group"],
    deps = [
        ":FCM_lib",
        ":SNTPushClientFCM",
        ":SNTPushNotificationsTracker",
        ":SNTSyncConfigBundle",
        ":SNTSyncEventUpload",
        ":SNTSyncLogging",
        ":SNTSyncManager",
        ":SNTSyncPostflight",
        ":SNTSyncPreflight",
        ":SNTSyncRuleDownload",
        ":SNTSyncStage",
        ":SNTSyncState",
        ":broadcaster_lib",
        "//Source/common:EncodeEntitlements",
        "//Source/common:MOLAuthenticatingURLSession",
        "//Source/common:MOLCertificate",
        "//Source/common:MOLXPCConnection",
        "//Source/common:NKeyTokenValidator",
        "//Source/common:NSData+Zlib",
        "//Source/common:Pinning",
        "//Source/common:SNTCELFallbackRule",
        "//Source/common:SNTCommonEnums",
        "//Source/common:SNTConfigurator",
        "//Source/common:SNTDropRootPrivs",
        "//Source/common:SNTError",
        "//Source/common:SNTFileInfo",
        "//Source/common:SNTLogging",
        "//Source/common:SNTMetricSet",
        "//Source/common:SNTModeTransition",
        "//Source/common:SNTRule",
        "//Source/common:SNTSIPStatus",
        "//Source/common:SNTSignal",
        "//Source/common:SNTStoredEvent",
        "//Source/common:SNTStoredExecutionEvent",
        "//Source/common:SNTStoredFileAccessEvent",
        "//Source/common:SNTStoredNetworkFlowEvent",
        "//Source/common:SNTStoredNetworkMountEvent",
        "//Source/common:SNTStoredProcess",
        "//Source/common:SNTStoredSignalReport",
        "//Source/common:SNTStoredTemporaryAdminModeAuditEvent",
        "//Source/common:SNTStoredTemporaryMonitorModeAuditEvent",
        "//Source/common:SNTStoredUSBMountEvent",
        "//Source/common:SNTStrengthify",
        "//Source/common:SNTSyncConstants",
        "//Source/common:SNTSystemInfo",
        "//Source/common:SNTXPCBundleServiceInterface",
        "//Source/common:SNTXPCControlInterface",
        "//Source/common:String",
        "//Source/common/ne:SNTSyncNetworkExtensionSettings",
        "@OCMock",
    ],
)

santa_unit_test(
    name = "SNTSyncTest",
    deps = [":SNTSyncTestLib"],
)

santa_unit_test(
    name = "SNTSyncManagerTest",
    srcs = ["SNTSyncManagerTest.mm"],
    sdk_dylibs = ["libz"],
    deps = [
        ":FCM_lib",
        ":SNTPushClientFCM",
        ":SNTPushNotificationsTracker",
        ":SNTSyncConfigBundle",
        ":SNTSyncEventUpload",
        ":SNTSyncLogging",
        ":SNTSyncManager",
        ":SNTSyncPostflight",
        ":SNTSyncPreflight",
        ":SNTSyncRuleDownload",
        ":SNTSyncStage",
        ":SNTSyncState",
        ":SyncV2",
        ":broadcaster_lib",
        "//Source/common:EncodeEntitlements",
        "//Source/common:MOLAuthenticatingURLSession",
        "//Source/common:MOLCertificate",
        "//Source/common:MOLXPCConnection",
        "//Source/common:NKeyTokenValidator",
        "//Source/common:NSData+Zlib",
        "//Source/common:Pinning",
        "//Source/common:SNTCELFallbackRule",
        "//Source/common:SNTCommonEnums",
        "//Source/common:SNTConfigurator",
        "//Source/common:SNTDropRootPrivs",
        "//Source/common:SNTFileInfo",
        "//Source/common:SNTLogging",
        "//Source/common:SNTMetricSet",
        "//Source/common:SNTNetworkFlowRule",
        "//Source/common:SNTRule",
        "//Source/common:SNTSIPStatus",
        "//Source/common:SNTSignal",
        "//Source/common:SNTStoredEvent",
        "//Source/common:SNTStoredExecutionEvent",
        "//Source/common:SNTStoredFileAccessEvent",
        "//Source/common:SNTStoredNetworkFlowEvent",
        "//Source/common:SNTStoredNetworkMountEvent",
        "//Source/common:SNTStoredProcess",
        "//Source/common:SNTStoredSignalReport",
        "//Source/common:SNTStoredTemporaryMonitorModeAuditEvent",
        "//Source/common:SNTStoredUSBMountEvent",
        "//Source/common:SNTStrengthify",
        "//Source/common:SNTSyncConstants",
        "//Source/common:SNTSystemInfo",
        "//Source/common:SNTXPCBundleServiceInterface",
        "//Source/common:SNTXPCControlInterface",
        "//Source/common:String",
        "//Source/common/ne:SNTSyncNetworkExtensionSettings",
        "@OCMock",
        "@abseil-cpp//absl/cleanup:cleanup",
        "@northpolesec_protos//sync:v1_cc_proto",
        "@protobuf//src/google/protobuf/json",
    ],
)

objc_library(
    name = "broadcaster_lib",
    srcs = ["SNTSyncBroadcaster.mm"],
    hdrs = ["SNTSyncBroadcaster.h"],
    visibility = ["//:santa_package_group"],
    deps = [
        "//Source/common:MOLXPCConnection",
        "//Source/common:SNTXPCSyncServiceInterface",
    ],
)

objc_library(
    name = "santass_lib",
    srcs = [
        "SNTSyncService.h",
        "SNTSyncService.mm",
        "main.mm",
    ],
    deps = [
        ":broadcaster_lib",
        ":sync_lib",
        "//Source/common:MOLCodesignChecker",
        "//Source/common:MOLXPCConnection",
        "//Source/common:SNTDropRootPrivs",
        "//Source/common:SNTExportConfiguration",
        "//Source/common:SNTLogging",
        "//Source/common:SNTStrengthify",
        "//Source/common:SNTXPCControlInterface",
        "//Source/common:SNTXPCSyncServiceInterface",
    ],
)

macos_command_line_application(
    name = "santasyncservice",
    bundle_id = "com.northpolesec.santa.syncservice",
    codesignopts = [
        "--timestamp=none",
        "--force",
        "--options library,kill,runtime",
    ],
    infoplists = ["Info.plist"],
    minimum_os_version = SANTA_MINIMUM_OS_VERSION,
    provisioning_profile = select({
        "//:adhoc_build": None,
        "//conditions:default": "@profiles//:santa_dev",
    }),
    version = "//:version",
    visibility = ["//:santa_package_group"],
    deps = [":santass_lib"],
)

santa_unit_test(
    name = "SNTSyncManagerNATSTest",
    srcs = ["SNTSyncManagerNATSTest.mm"],
    deps = [
        ":sync_lib",
        "//Source/common:MOLXPCConnection",
        "//Source/common:SNTConfigurator",
        "@OCMock",
    ],
)

test_suite(
    name = "unit_tests",
    tests = [
        ":SNTSyncConfigBundleTest",
        ":SNTSyncManagerNATSTest",
        ":SNTSyncManagerTest",
        ":SNTSyncTest",
    ],
    visibility = ["//:santa_package_group"],
)
