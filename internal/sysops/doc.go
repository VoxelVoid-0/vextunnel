// Package sysops implements privileged, on-demand Linux host operations
// (BBR/CAKE network tuning, firewall rules, and fail2ban integration).
//
// Strict boundary: sysops is strictly CLI-only and MUST NEVER be imported by
// the unprivileged vextunnel serve daemon or any packet-handling package.
package sysops
