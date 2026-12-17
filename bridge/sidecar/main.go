// ds-sidecar — a fingerprint-preserving forward proxy for the DeepSeek bridge.
//
// Node cannot emit Chrome's TLS (JA3/JA4) or HTTP/2 (Akamai) fingerprint. This
// tiny Go process does: it wraps bogdanfinn/tls-client (uTLS + fhttp) and speaks
// the *real* Chrome ClientHello + HTTP/2 SETTINGS/priority/header order.
//
// Node posts a request envelope to 127.0.0.1:8787/fetch and gets the target's
// response back byte-for-byte (status, headers, streamed body). Optionally the
// request egresses through a residential proxy, so IP + TLS + HTTP/2 + headers
// all match a real device.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
)

type envelope struct {
	Method      string     `json:"method"`
	URL         string     `json:"url"`
	Proxy       string     `json:"proxy"`
	Profile     string     `json:"profile"`
	Headers     [][]string `json:"headers"`
	HeaderOrder []string   `json:"header_order"`
	BodyB64     string     `json:"body_b64"`
	TimeoutMs   int        `json:"timeout_ms"`
}

var hopHeaders = map[string]bool{
	"connection": true, "proxy-connection": true, "keep-alive": true,
	"transfer-encoding": true, "upgrade": true, "te": true, "trailer": true,
}

var (
	mu    sync.Mutex
	cache = map[string]tls_client.HttpClient{}
)

func profileFor(name string) profiles.ClientProfile {
	switch strings.ToLower(name) {
	case "chrome_android", "chrome_mobile", "android", "chrome", "":
		return profiles.Chrome_154
	case "chrome_120":
		return profiles.Chrome_120
	case "chrome_131":
		return profiles.Chrome_131
	case "chrome_133":
		return profiles.Chrome_133
	case "chrome_144":
		return profiles.Chrome_144
	case "chrome_150":
		return profiles.Chrome_150
	case "chrome_152":
		return profiles.Chrome_152
	case "firefox", "firefox_133":
		return profiles.Firefox_133
	case "safari", "safari_27":
		return profiles.Safari_27_2
	default:
		return profiles.Chrome_154
	}
}

func proxyURL(p string) string {
	if p == "" {
		return ""
	}
	if strings.Contains(p, "://") {
		return p
	}
	return "http://" + p
}

func clientFor(profileName, proxy string) (tls_client.HttpClient, error) {
	key := profileName + "|" + proxy
	mu.Lock()
	defer mu.Unlock()
	if c, ok := cache[key]; ok {
		return c, nil
	}
	opts := []tls_client.HttpClientOption{
		tls_client.WithTimeoutSeconds(90),
		tls_client.WithClientProfile(profileFor(profileName)),
		tls_client.WithTransportOptions(&tls_client.TransportOptions{DisableCompression: true}),
		tls_client.WithCookieJar(tls_client.NewCookieJar()),
	}
	if proxy != "" {
		opts = append(opts, tls_client.WithProxyUrl(proxyURL(proxy)))
	}
	c, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(), opts...)
	if err != nil {
		return nil, err
	}
	cache[key] = c
	return c, nil
}

func handleFetch(w http.ResponseWriter, r *http.Request) {
	var env envelope
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&env); err != nil {
		http.Error(w, "bad envelope: "+err.Error(), http.StatusBadRequest)
		return
	}
	if env.Method == "" {
		env.Method = "GET"
	}
	if env.URL == "" {
		http.Error(w, "missing url", http.StatusBadRequest)
		return
	}

	cl, err := clientFor(env.Profile, env.Proxy)
	if err != nil {
		http.Error(w, "client: "+err.Error(), http.StatusBadGateway)
		return
	}

	var body io.Reader
	if env.BodyB64 != "" {
		b, err := base64.StdEncoding.DecodeString(env.BodyB64)
		if err != nil {
			http.Error(w, "bad body_b64", http.StatusBadRequest)
			return
		}
		body = bytes.NewReader(b)
	}

	req, err := fhttp.NewRequest(env.Method, env.URL, body)
	if err != nil {
		http.Error(w, "build req: "+err.Error(), http.StatusBadRequest)
		return
	}
	order := env.HeaderOrder
	if len(order) == 0 {
		for _, kv := range env.Headers {
			if len(kv) == 2 {
				order = append(order, kv[0])
			}
		}
	}
	for _, kv := range env.Headers {
		if len(kv) != 2 {
			continue
		}
		req.Header.Set(kv[0], kv[1])
	}
	// control header order (h1.1) and pseudo-header order (h2) like Chrome
	req.Header[fhttp.HeaderOrderKey] = order
	req.Header[fhttp.PHeaderOrderKey] = []string{":method", ":authority", ":scheme", ":path"}

	resp, err := cl.Do(req)
	if err != nil {
		http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for k, vs := range resp.Header {
		if hopHeaders[strings.ToLower(k)] {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("X-Sidecar", "1")
	w.WriteHeader(resp.StatusCode)

	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			break
		}
	}
}

func main() {
	addr := os.Getenv("SIDECAR_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8787"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/fetch", handleFetch)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		fmt.Fprintf(w, `{"ok":true,"service":"ds-sidecar","profiles":["chrome_android","chrome_154","firefox","safari"],"time":%q}`, time.Now().UTC().Format(time.RFC3339))
	})
	log.Printf("ds-sidecar listening on %s", addr)
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 20 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
