package handlers

import (
	"crypto/des"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"fmt"
	"html/template"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"unsafe"
)

func user(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	// ruleid: go.sql-injection
	db.Query("SELECT * FROM users WHERE id = " + id)
	// ok: go.sql-injection
	db.Query("SELECT * FROM users WHERE id = $1", id)
	n, _ := strconv.Atoi(id)
	// ok: go.sql-injection
	db.Query("SELECT * FROM users WHERE id = " + strconv.Itoa(n))
	// ruleid: go.sql-string-format
	db.Query(fmt.Sprintf("SELECT * FROM t WHERE name = '%s'", "x"))
}

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	// ruleid: go.command-injection
	exec.Command("sh", "-c", "ping "+host).Run()
	// ok: go.command-injection
	exec.Command("ping", "-c", "1", "example.com").Run()
}

func download(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("f")
	// ruleid: go.path-traversal
	b, _ := os.ReadFile("/srv/" + name)
	// ruleid: go.reflected-xss
	w.Write([]byte("<p>" + name + "</p>"))
	// ok: go.reflected-xss
	w.Write([]byte("<p>ok</p>"))
	_ = b
}

func proxy(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.ssrf
	resp, _ := http.Get(r.URL.Query().Get("url"))
	// ok: go.ssrf
	resp2, _ := http.Get("https://api.example.com/health")
	_, _ = resp, resp2
	// ruleid: go.open-redirect
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)
	// ok: go.open-redirect
	http.Redirect(w, r, "/home", http.StatusFound)
}

func tpl(w http.ResponseWriter, r *http.Request) {
	t := template.New("x")
	// ruleid: go.template-injection
	t.Parse(r.FormValue("tpl"))
	v := r.FormValue("v")
	// ruleid: go.template-html-unescaped
	_ = template.HTML(v)
	// ok: go.template-html-unescaped
	_ = template.HTML("<b>static</b>")
}

func crypto() {
	// ruleid: go.weak-hash
	_ = md5.Sum([]byte("x"))
	// ok: go.weak-hash
	_ = sha256.Sum256([]byte("x"))
	// ruleid: go.weak-cipher
	_, _ = des.NewCipher(key)
	// ruleid: go.tls-insecure-skip-verify
	_ = &tls.Config{ServerName: "x", InsecureSkipVerify: true}
	// ok: go.tls-insecure-skip-verify
	_ = &tls.Config{ServerName: "x"}
	// ruleid: go.tls-min-version
	_ = &tls.Config{MinVersion: tls.VersionTLS10}
	// ok: go.tls-min-version
	_ = &tls.Config{MinVersion: tls.VersionTLS12}
	// ruleid: go.math-rand-security
	token := rand.Int63()
	// ok: go.math-rand-security
	jitter := rand.Intn(100)
	_, _ = token, jitter
}

func misc() {
	// ruleid: go.unhandled-http-server-timeouts
	http.ListenAndServe(":8080", nil)
	// ruleid: go.file-permissions
	os.WriteFile("/tmp/x", nil, 0777)
	// ok: go.file-permissions
	os.WriteFile("/tmp/x", nil, 0600)
	// ruleid: go.hardcoded-credentials
	password := "hunter2hunter2"
	// ok: go.hardcoded-credentials
	password = os.Getenv("DB_PASSWORD")
	_ = password
	// ruleid: go.unsafe-pointer
	_ = unsafe.Pointer(&password)
}
