//go:build race

package web_test

// raceEnabled: the race detector slows code several times over, so
// absolute latency limits are not checked under it (see make perf).
const raceEnabled = true
