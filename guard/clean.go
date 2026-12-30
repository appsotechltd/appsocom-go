package guard

import (
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// What leaves the app is an address, a method, a path, a status and a browser
// name. An ordinary query stays behind whole; one holding characters attacks
// use is sent, less any value whose name says it is secret.

var (
	secretName = regexp.MustCompile(`(?i)(pass|pwd|secret|token|code|key|auth|session|sess|sid|sig|otp|pin|cookie|credential|jwt|state|nonce|assertion|saml|card|cvv|email|phone)`)
	// Letters, digits and the marks of ordinary words, numbers, dates and links.
	ordinary = regexp.MustCompile(`^[\pL\pN \-_.,:@+!?/#&=~|]*$`)
	// A long run with digits in it, such as an id or a link's token.
	longRun  = regexp.MustCompile(`[A-Za-z0-9_\-.=]{20,}`)
	hasDigit = regexp.MustCompile(`[0-9]`)
	emailish = regexp.MustCompile(`(?i)[a-z0-9._%+\-]+(@|%40)[a-z0-9.\-]+\.[a-z]{2,}`)
)

func clean(path, query string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	out := hide(path)
	if q := cleanQuery(query); q != "" {
		out += "?" + q
	}
	return cut(out, 2000)
}

func cleanQuery(query string) string {
	if query == "" {
		return ""
	}
	query = cut(query, 4000)
	var keep []string
	for _, pair := range strings.Split(query, "&") {
		name, value, _ := strings.Cut(pair, "=")
		if plain(name) && plain(value) {
			continue
		}
		if secretName.MatchString(name) {
			value = "[removed]"
			if !plain(name) {
				name = "[removed]"
			}
		}
		keep = append(keep, hide(name)+"="+hide(value))
	}
	return strings.Join(keep, "&")
}

// plain says a query part holds nothing an attack needs. What can't be decoded
// is not plain.
func plain(s string) bool {
	for i := 0; i < 3; i++ {
		d, err := url.QueryUnescape(s)
		if err != nil || !utf8.ValidString(d) {
			return false
		}
		if d == s {
			break
		}
		s = d
	}
	return ordinary.MatchString(s) && !strings.Contains(s, "..") && !strings.Contains(s, "//") && !strings.Contains(s, "--")
}

func hide(s string) string {
	s = emailish.ReplaceAllString(s, "[email]")
	return longRun.ReplaceAllStringFunc(s, func(run string) string {
		if hasDigit.MatchString(run) && !strings.Contains(run, "..") {
			return "[id]"
		}
		return run
	})
}

func cut(s string, n int) string {
	if len(s) > n {
		s = s[:n]
		for len(s) > 0 && !utf8.ValidString(s[len(s)-min(len(s), 4):]) && len(s) > n-4 {
			s = s[:len(s)-1]
		}
	}
	return strings.ToValidUTF8(s, "")
}
