package base

import "fmt"

// Windows FILETIME and Unix time to ISO-8601 conversion.

const (
	// FiletimeTicksPerSecond is the number of FILETIME ticks (100 ns) in a second.
	FiletimeTicksPerSecond uint64 = 10_000_000
	// FiletimeUnixEpochSeconds is the seconds between 1601-01-01 (the
	// FILETIME epoch) and 1970-01-01.
	FiletimeUnixEpochSeconds uint64 = 11_644_473_600
	// FiletimeUnixEpochTicks is the FILETIME of 1970-01-01.
	FiletimeUnixEpochTicks = FiletimeUnixEpochSeconds * FiletimeTicksPerSecond

	// Unix time of 0001-01-01T00:00:00Z and 9999-12-31T23:59:59Z, the range
	// four-digit years cover.
	minUnixSeconds int64 = -62_135_596_800
	maxUnixSeconds int64 = 253_402_300_799
)

// UnixTimeToISO converts seconds since 1970-01-01 UTC (a minidump's time_t
// fields) to an ISO-8601 UTC timestamp.
func UnixTimeToISO(seconds uint64) (string, bool) {
	if seconds > uint64(maxUnixSeconds) {
		return "", false
	}
	return iso(int64(seconds), nil)
}

// UnixSecondsToISO formats Unix time seconds, which may be before 1970, as
// ISO-8601 UTC, with ticks (100 ns units) as a fraction of the second when
// not zero; ok=false outside years 1 to 9999.
func UnixSecondsToISO(seconds int64, ticks uint32) (string, bool) {
	if ticks == 0 {
		return iso(seconds, nil)
	}
	return iso(seconds, &ticks)
}

// FiletimeToISO converts a Windows FILETIME value to an ISO-8601 UTC
// timestamp. A FILETIME before 1970 is ok=false: in practice it is an unset
// field, not a date.
func FiletimeToISO(ft uint64) (string, bool) {
	seconds, ok := filetimeUnixSeconds(ft)
	if !ok {
		return "", false
	}
	return iso(seconds, nil)
}

// FiletimeToISOPrecise is a FILETIME as ISO-8601 UTC to its 100 ns tick,
// 2026-10-15T23:31:38.9602438Z.
func FiletimeToISOPrecise(ft uint64) (string, bool) {
	seconds, ok := filetimeUnixSeconds(ft)
	if !ok {
		return "", false
	}
	ticks := uint32(ft % FiletimeTicksPerSecond)
	return iso(seconds, &ticks)
}

// filetimeUnixSeconds is the Unix time of FILETIME ft, ok=false before 1970.
func filetimeUnixSeconds(ft uint64) (int64, bool) {
	whole := ft / FiletimeTicksPerSecond
	if whole < FiletimeUnixEpochSeconds {
		return 0, false
	}
	seconds := whole - FiletimeUnixEpochSeconds
	if seconds > 1<<63-1 {
		return 0, false
	}
	return int64(seconds), true
}

func iso(seconds int64, ticks *uint32) (string, bool) {
	if seconds < minUnixSeconds || seconds > maxUnixSeconds {
		return "", false
	}
	days := floorDiv(seconds, 86_400)
	daySeconds := seconds - days*86_400
	h := daySeconds / 3_600
	m := daySeconds % 3_600 / 60
	s := daySeconds % 60
	y, mo, d := daysToYMD(days)
	if ticks != nil {
		return fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02d.%07dZ", y, mo, d, h, m, s, *ticks), true
	}
	return fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", y, mo, d, h, m, s), true
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}

// daysToYMD is the proleptic-Gregorian (year, month, day) days days after
// 1970-01-01, by Howard Hinnant's civil_from_days; days may be negative.
func daysToYMD(days int64) (int64, int64, int64) {
	days += 719_468
	var era int64
	if days >= 0 {
		era = days / 146_097
	} else {
		era = (days - 146_096) / 146_097
	}
	doe := days - era*146_097
	yoe := (doe - doe/1460 + doe/36524 - doe/146_096) / 365
	y := yoe + era*400
	doy := doe - (365*yoe + yoe/4 - yoe/100)
	mp := (5*doy + 2) / 153
	d := doy - (153*mp+2)/5 + 1
	m := mp - 9
	if mp < 10 {
		m = mp + 3
	}
	if m <= 2 {
		y++
	}
	return y, m, d
}
