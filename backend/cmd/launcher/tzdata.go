package main

// The images are Alpine without a zoneinfo directory, so the binary carries the IANA time zone
// database itself. Without it time.LoadLocation resolves only UTC there, and a schedule or drift
// check in any other zone is refused, or read as UTC.
import _ "time/tzdata"
