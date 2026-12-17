package store

import (
	"net/netip"
	"regexp"
	"sync"
)

// SQL helper functions used by the filter language. The SQLite driver
// registers them (driver.go); the Python test bridge has equivalents.

var (
	reMu    sync.Mutex
	reCache = map[string]*regexp.Regexp{}
)

// Regexp implements SQL "value REGEXP pattern" (SQLite calls
// regexp(pattern, value)). Go's RE2 engine has no backtracking, so a
// hostile pattern cannot hang a query.
func Regexp(pattern, value string) (bool, error) {
	reMu.Lock()
	re, ok := reCache[pattern]
	if !ok {
		var err error
		if re, err = regexp.Compile(pattern); err != nil {
			reMu.Unlock()
			return false, err
		}
		if len(reCache) > 256 {
			reCache = map[string]*regexp.Regexp{}
		}
		reCache[pattern] = re
	}
	reMu.Unlock()
	return re.MatchString(value), nil
}

// CIDR implements tat_cidr(ip, prefix): 1 if ip is inside prefix.
func CIDR(ip, prefix string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		return false
	}
	return p.Contains(a.Unmap())
}
