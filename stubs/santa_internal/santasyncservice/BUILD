load("@rules_cc//cc:defs.bzl", "objc_library")

licenses(["notice"])

objc_library(
    name = "SyncV2",
    srcs = ["SyncV2.mm"],
    visibility = ["@santa//:santa_package_group"],
    deps = ["@santa//Source/santasyncservice:SyncV2"],
)
