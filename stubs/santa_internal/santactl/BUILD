load("@rules_cc//cc:defs.bzl", "objc_library")

licenses(["notice"])

# santactl commands register themselves at load time, so the public build
# links nothing here and has none of these subcommands.
# ponytail: one empty target per moved command. If more commands move, replace
# them with a single aggregate target.
objc_library(
    name = "SNTCommandAdminMode",
    visibility = ["@santa//:santa_package_group"],
)

objc_library(
    name = "SNTCommandCommand",
    visibility = ["@santa//:santa_package_group"],
)

objc_library(
    name = "SNTCommandMonitorMode",
    visibility = ["@santa//:santa_package_group"],
)

objc_library(
    name = "SNTCommandSandbox",
    visibility = ["@santa//:santa_package_group"],
)

objc_library(
    name = "SNTCommandTelemetry",
    visibility = ["@santa//:santa_package_group"],
)
