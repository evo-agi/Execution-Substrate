// Package runlimit holds the limit on a run's numbers that ES and the
// supervisor it stages both check.
package runlimit

// Maximum is the largest number ES takes for a run's time in seconds, its CPU
// in MHz or its memory in MiB. The supervisor takes no longer time either.
const Maximum = 1<<31 - 1
