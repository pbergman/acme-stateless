package main

import (
	"fmt"
	"net/http"
	"os"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: http01 <thumbprint>")
		os.Exit(1)
	}
	tp := os.Args[1]
	addr := "127.0.0.1:5002"
	if len(os.Args) >= 3 {
		addr = os.Args[2]
	}

	const prefix = "/.well-known/acme-challenge/"
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		token := strings.TrimPrefix(r.URL.Path, prefix)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "%s.%s", token, tp)
	})

	if err := http.ListenAndServe(addr, nil); err != nil {
		fmt.Fprintf(os.Stderr, "http01 server error: %v\n", err)
		os.Exit(1)
	}
}
