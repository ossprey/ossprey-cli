package env

import (
	"os"
	"strings"
)

const (
	SkipCIEnv = "OSSPREY_SKIP_CI"

	// PassiveEnv and CacheScanOnlyEnv name the same behaviour: submit the scan,
	// never wait for a verdict, never fail the caller. CacheScanOnlyEnv is the
	// original CI-facing spelling, kept working indefinitely because it is set
	// in pipelines we do not control.
	PassiveEnv       = "OSSPREY_PASSIVE"
	CacheScanOnlyEnv = "OSSPREY_CI_CACHE_SCAN_ONLY"
	VerboseEnv       = "OSSPREY_VERBOSE"

	// MonitorIDEnv carries a monitor's ingest token, which lets a machine submit
	// with no login and no API key. Set by `ossprey shim install --monitor`.
	MonitorIDEnv = "OSSPREY_MONITOR_ID"

	// OnTooLargeEnv says what to do with a package the platform reports as too
	// large to verify: warn (the default), block or allow. The forwarders parse
	// no flags, so this is their only setting; scan, check and init take
	// --on-too-large over it.
	OnTooLargeEnv = "OSSPREY_ON_TOO_LARGE"

	// OnUnavailableEnv says what to do with a package the known-malware lookup
	// answered as unavailable (its data could not be read): warn (the
	// default), block or allow. Read by the pre-commit hook, under its
	// --on-unavailable.
	OnUnavailableEnv = "OSSPREY_ON_UNAVAILABLE"
)

// OnUnavailable returns OSSPREY_ON_UNAVAILABLE as set, for scan.ParseUnavailablePolicy.
func OnUnavailable() string { return os.Getenv(OnUnavailableEnv) }

// OnTooLarge returns OSSPREY_ON_TOO_LARGE as set, for scan.ParseTooLargePolicy.
func OnTooLarge() string { return os.Getenv(OnTooLargeEnv) }

func SkipCI() bool { return boolEnv(SkipCIEnv) }

// Passive reports whether passive mode is set by either env var.
func Passive() bool { return boolEnv(PassiveEnv) || boolEnv(CacheScanOnlyEnv) }

// MonitorID returns the configured monitor ingest token, or "" if unset.
func MonitorID() string { return strings.TrimSpace(os.Getenv(MonitorIDEnv)) }

// Verbose reports whether detailed diagnostics should be printed. It is an env
// var and not only a flag because the forwarders run with DisableFlagParsing:
// `ossprey npm install x` has no way to accept a -v that npm does not also see.
func Verbose() bool { return boolEnv(VerboseEnv) }

func boolEnv(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "", "0", "false", "no", "off":
		return false
	default:
		return true
	}
}
