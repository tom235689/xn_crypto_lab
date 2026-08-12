// Command xn-crypto-lab is a standalone encrypt/decrypt workbench for the
// xn_nanyou app API wire format. It re-implements the ciphers and signatures
// used between the Flutter/PWA client and the Go backend, and serves a local
// browser UI for them.
//
// It holds no key material of its own: profiles are read from a project
// checkout at startup (auto-detected, or -project <path>), and anything else
// can be typed into the UI.
//
//	go run .                 # http://127.0.0.1:8787
//	go run . -project D:\Work\China\work\master\xn_nanyou -port 9000
package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"xn-crypto-lab/wire"
)

//go:embed web
var webFS embed.FS

type server struct {
	catalog *wire.Catalog
}

func main() {
	var (
		port       = flag.Int("port", 8787, "port to listen on")
		host       = flag.String("host", "127.0.0.1", "address to bind (localhost only by default)")
		projectDir = flag.String("project", "", "path to the xn_nanyou checkout to read key profiles from")
		noOpen     = flag.Bool("no-open", false, "do not open a browser window")
	)
	flag.Parse()

	resolved := *projectDir
	if resolved == "" {
		resolved = wire.FindProjectDir("")
	} else if !strings.HasPrefix(resolved, "-") {
		resolved = wire.FindProjectDir(resolved)
	}

	srv := &server{catalog: wire.LoadCatalog(resolved)}
	srv.report()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/exec", srv.handleExec)
	mux.HandleFunc("/api/profiles", srv.handleProfiles)
	mux.Handle("/", srv.handleUI())

	address := fmt.Sprintf("%s:%d", *host, *port)
	listener, err := net.Listen("tcp", address)
	if err != nil {
		log.Fatalf("cannot listen on %s: %v", address, err)
	}

	url := fmt.Sprintf("http://%s/", listener.Addr().String())
	// Console output stays ASCII: a legacy Windows codepage would garble
	// arrows and dashes. The UI is served as UTF-8 and has no such limit.
	fmt.Printf("\n  xn-crypto-lab  ->  %s\n  press Ctrl+C to stop\n\n", url)
	if !*noOpen {
		openBrowser(url)
	}

	httpServer := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	done := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt, syscall.SIGTERM)
	go func() {
		if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("server stopped: %v", err)
		}
	}()

	<-done
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	fmt.Println("  stopped")
}

// report prints where the key profiles came from, so a wrong or missing
// checkout is obvious before the first decrypt attempt fails.
func (s *server) report() {
	catalog := s.catalog
	if catalog.ProjectDir == "" {
		fmt.Println("  project:  not found - key profiles must be entered by hand")
	} else {
		fmt.Printf("  project:  %s\n", catalog.ProjectDir)
	}
	if len(catalog.Sources) > 0 {
		fmt.Printf("  profiles: %d app + %d media, from %s\n",
			len(catalog.App), len(catalog.Media), strings.Join(catalog.Sources, ", "))
	}
	for _, warning := range catalog.Warnings {
		fmt.Printf("  warning:  %s\n", warning)
	}
}

func (s *server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.catalog)
}

func (s *server) handleExec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, execResponse{Error: "POST only"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, execResponse{Error: "cannot read request"})
		return
	}
	var request execRequest
	if err := json.Unmarshal(body, &request); err != nil {
		writeJSON(w, http.StatusBadRequest, execResponse{Error: "cannot parse request: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.exec(request))
}

// handleUI serves the embedded single-page app with caching disabled, so an
// edit to web/index.html shows up on reload during development.
func (s *server) handleUI() http.Handler {
	files, err := fs.Sub(webFS, "web")
	if err != nil {
		log.Fatalf("cannot open embedded ui: %v", err)
	}
	fileServer := http.FileServer(http.FS(files))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		fileServer.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}
