// Package ui embeds the single-page admin web interface.
package ui

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed index.html app.js theme.js style.css favicon.svg vendor/tweetnacl.js
var assets embed.FS

// Handler serves the embedded admin UI at /.
func Handler() http.Handler {
	sub, err := fs.Sub(assets, ".")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(sub))
	mux := http.NewServeMux()
	// The assets are embedded in the binary and change on every upgrade, but
	// they have no ETag/Last-Modified metadata. Force clients to revalidate so
	// an old app.js cannot hide newly added pages (for example the proxy tab).
	// CSP keeps the panel free of external content; 'unsafe-inline' in
	// style-src only covers the style="" attributes in the markup.
	// frame-ancestors 'none' blocks clickjacking of the admin UI.
	//
	// connect-src names the Cloud Shell / Cloud Workstation preview domains
	// explicitly: when their auth proxy sees a request without its per-port
	// cookie it answers with a 302 to
	// https://<port>-<...>/_cloudshell/forwardAuthCookie. That host is a
	// different origin than the panel page, so without an entry here it would
	// fall back to default-src 'self' and the browser would block the
	// redirect (visible as a CSP violation and a stuck panel).
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; "+
				"connect-src 'self' https://*.cloudshell.dev https://*.cloudworkstations.dev; "+
				"style-src 'self' 'unsafe-inline'; "+
				"frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fileServer.ServeHTTP(w, r)
	}))
	return mux
}
