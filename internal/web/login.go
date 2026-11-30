package web

import "net/http"

// LoginPlaceholder answers the provider's login redirect until the htmx
// login flow exists (ticket 123ru7v3ck3). It never authenticates anyone.
func LoginPlaceholder(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotImplemented)
	_, _ = w.Write([]byte("The login page is not built yet.\n"))
}
