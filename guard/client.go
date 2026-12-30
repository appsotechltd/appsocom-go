package guard

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// Cloudflare's published ranges (cloudflare.com/ips).
var cloudflare = func() (out []netip.Prefix) {
	for _, s := range strings.Fields(`173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
		108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13
		104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32
		2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32`) {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// clientIP starts from the connection and steps back only through known proxies.
func (g *Guard) clientIP(r *http.Request) string {
	if g.cfg.ClientIP != nil {
		if a, ok := address(g.cfg.ClientIP(r)); ok {
			return a.String()
		}
		return ""
	}
	at, ok := address(r.RemoteAddr)
	if !ok {
		return ""
	}
	if within(at, g.proxies) {
		hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		for i := len(hops) - 1; i >= 0 && within(at, g.proxies); i-- {
			hop, ok := address(hops[i])
			if !ok {
				break
			}
			at = hop
		}
	}
	if g.cfg.Cloudflare && within(at, cloudflare) {
		if a, ok := address(r.Header.Get("CF-Connecting-IP")); ok {
			at = a
		}
	}
	return at.String()
}

func address(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

func within(a netip.Addr, ranges []netip.Prefix) bool {
	for _, p := range ranges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func prefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func safeURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	h := u.Hostname()
	return u.Scheme == "https" || u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1")
}

// recorder notes the status and how many bytes of body were written, and offers
// streaming and upgrades only when the writer under it does, since handlers ask.
type recorder struct {
	http.ResponseWriter
	status   int
	bytes    int64
	hijacked bool
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

// size is the body's size, or nil when it can't be known (a connection taken over).
func (r *recorder) size() *int64 {
	if r.hijacked {
		return nil
	}
	n := r.bytes
	return &n
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

type flusher struct{ r *recorder }

func (f flusher) Flush() {
	if f.r.status == 0 {
		f.r.status = http.StatusOK
	}
	f.r.ResponseWriter.(http.Flusher).Flush()
}

type hijacker struct{ r *recorder }

func (h hijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h.r.status == 0 {
		h.r.status = http.StatusSwitchingProtocols
	}
	h.r.hijacked = true
	return h.r.ResponseWriter.(http.Hijacker).Hijack()
}

type readerFrom struct{ r *recorder }

func (f readerFrom) ReadFrom(src io.Reader) (int64, error) {
	if f.r.status == 0 {
		f.r.status = http.StatusOK
	}
	n, err := f.r.ResponseWriter.(io.ReaderFrom).ReadFrom(src)
	f.r.bytes += n
	return n, err
}

func (r *recorder) wrap() http.ResponseWriter {
	_, f := r.ResponseWriter.(http.Flusher)
	_, h := r.ResponseWriter.(http.Hijacker)
	_, c := r.ResponseWriter.(io.ReaderFrom)
	switch {
	case f && h && c: // HTTP/1.1
		return struct {
			*recorder
			flusher
			hijacker
			readerFrom
		}{r, flusher{r}, hijacker{r}, readerFrom{r}}
	case f && h:
		return struct {
			*recorder
			flusher
			hijacker
		}{r, flusher{r}, hijacker{r}}
	case f: // HTTP/2
		return struct {
			*recorder
			flusher
		}{r, flusher{r}}
	}
	return r
}
