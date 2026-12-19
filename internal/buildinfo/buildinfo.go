// Package buildinfo holds the version metadata for gg-ng binaries.
package buildinfo

// Version is the semantic version of the current gg-ng build.
// It is set at build time via -ldflags; defaults to "dev".
var Version = "dev"

// Commit is the git commit hash the binary was built from.
// It is set at build time via -ldflags; defaults to "unknown".
var Commit = "unknown"

// GoVersion is the Go toolchain version used for the build.
var GoVersion = "unknown"
