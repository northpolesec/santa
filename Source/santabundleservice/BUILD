load("@rules_apple//apple:macos.bzl", "macos_command_line_application")
load("@rules_cc//cc:defs.bzl", "objc_library")
load("//:helper.bzl", "SANTA_MINIMUM_OS_VERSION", "santa_unit_test")

licenses(["notice"])

objc_library(
    name = "santabs_lib",
    srcs = [
        "SNTBundleService.h",
        "SNTBundleService.mm",
        "main.mm",
    ],
    deps = [
        "//Source/common:Glob",
        "//Source/common:MOLCodesignChecker",
        "//Source/common:MOLXPCConnection",
        "//Source/common:SNTFileInfo",
        "//Source/common:SNTLogging",
        "//Source/common:SNTStoredExecutionEvent",
        "//Source/common:SNTXPCBundleServiceInterface",
        "//Source/common:SNTXPCNotifierInterface",
        "//Source/common:SigningIDHelpers",
        "@FMDB",
    ],
)

macos_command_line_application(
    name = "santabundleservice",
    bundle_id = "com.northpolesec.santa.bundleservice",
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
    deps = [":santabs_lib"],
)

santa_unit_test(
    name = "SNTBundleServiceTest",
    srcs = ["SNTBundleServiceTest.mm"],
    deps = [
        ":santabs_lib",
        "//Source/common:MOLXPCConnection",
        "//Source/common:SNTStoredExecutionEvent",
        "@OCMock",
    ],
)

test_suite(
    name = "unit_tests",
    tests = [
        ":SNTBundleServiceTest",
    ],
    visibility = ["//:santa_package_group"],
)
