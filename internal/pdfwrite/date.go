package pdfwrite

import (
	"fmt"
	"strings"
	"time"
)

// Date writes t as a PDF date, D:YYYYMMDDHHmmSS+HH'mm'.
func Date(t time.Time) string {
	_, off := t.Zone()
	sign := '+'
	if off < 0 {
		sign, off = '-', -off
	}
	return fmt.Sprintf("D:%s%c%02d'%02d'", t.Format("20060102150405"), sign, off/3600, off%3600/60)
}

// ParseDate reads a PDF date string, D:YYYYMMDDHHmmSSOHH'mm'.
func ParseDate(s string) (time.Time, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "D:")
	if len(s) < 4 {
		return time.Time{}, false
	}
	digits := func(i, n, def int) int {
		if len(s) < i+n {
			return def
		}
		v := 0
		for _, c := range s[i : i+n] {
			if c < '0' || c > '9' {
				return def
			}
			v = v*10 + int(c-'0')
		}
		return v
	}
	year, mon, day := digits(0, 4, 0), digits(4, 2, 1), digits(6, 2, 1)
	hh, mm, ss := digits(8, 2, 0), digits(10, 2, 0), digits(12, 2, 0)
	loc := time.UTC
	if len(s) > 14 {
		switch s[14] {
		case '+', '-':
			rest := strings.NewReplacer("'", "").Replace(s[15:])
			oh, om := 0, 0
			fmt.Sscanf(rest, "%2d%2d", &oh, &om)
			off := (oh*60 + om) * 60
			if s[14] == '-' {
				off = -off
			}
			loc = time.FixedZone("", off)
		}
	}
	if year == 0 {
		return time.Time{}, false
	}
	return time.Date(year, time.Month(mon), day, hh, mm, ss, 0, loc), true
}
