load("@rules_cc//cc:defs.bzl", "objc_library")

licenses(["notice"])

objc_library(
    name = "SignalScanner",
    srcs = ["SignalScanner.mm"],
    visibility = ["@santa//:santa_package_group"],
    deps = ["@santa//Source/santad:SignalScanner"],
)

objc_library(
    name = "TelemetryExporter",
    srcs = ["TelemetryExporter.mm"],
    visibility = ["@santa//:santa_package_group"],
    deps = ["@santa//Source/santad:TelemetryExporter"],
)

objc_library(
    name = "CommandExecutor",
    srcs = ["CommandExecutor.mm"],
    visibility = ["@santa//:santa_package_group"],
    deps = ["@santa//Source/santad:CommandExecutor"],
)

objc_library(
    name = "CELv2Engine",
    srcs = ["CELv2Engine.mm"],
    visibility = ["@santa//:santa_package_group"],
    deps = ["@santa//Source/santad:CELv2Engine"],
)
