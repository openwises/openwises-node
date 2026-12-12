//go:build race

package liveentry

// raceEnabled: timing limits do not apply under the race detector.
const raceEnabled = true
