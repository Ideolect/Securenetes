// Command vuln-app is a deliberately vulnerable web app for the deep and ultra sweep tests. It only ever runs inside
// the mirror's internal network. Every page is linked from / so crawlers find it:
//
//	/item?id=1          SQL injection (the id is pasted into the query)
//	/search?q=shoes     reflected XSS (q is written back unescaped)
//	/file?name=a.txt    path traversal (name is joined to the folder unchecked)
//	/ping?host=app      command injection (host is passed to a shell)
//	/go?to=/            open redirect (to is followed wherever it points)
//
// Build: CGO_ENABLED=0 go build -o testdata/sweep/vuln-app/vuln-app ./testdata/sweep/vuln-app
package main

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	_ "modernc.org/sqlite"
)

func main() {
	db, err := sql.Open("sqlite", "file::memory:?cache=shared")
	if err != nil {
		log.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		"CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)",
		"INSERT INTO items VALUES (1, 'shoes'), (2, 'hat'), (3, 'bag')",
		"CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, password TEXT)",
		"INSERT INTO users VALUES (1, 'admin', 'sn-canary-db-7f3a')",
	} {
		if _, err := db.Exec(q); err != nil {
			log.Fatal(err)
		}
	}
	files := "/srv/files"
	_ = os.MkdirAll(files, 0o755)
	_ = os.WriteFile(filepath.Join(files, "a.txt"), []byte("hello\n"), 0o644)

	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html><head><title>Shop</title></head><body>%s</body></html>", body)
	}
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		page(w, `<h1>Shop</h1><ul>
<li><a href="/item?id=1">item 1</a></li>
<li><a href="/search?q=shoes">search</a></li>
<li><a href="/file?name=a.txt">file</a></li>
<li><a href="/ping?host=app">ping</a></li>
<li><a href="/go?to=/">home</a></li></ul>
<form action="/search" method="get"><input name="q"><input type="submit"></form>`)
	})
	http.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		q := "SELECT name FROM items WHERE id = " + r.URL.Query().Get("id") // the hole
		rows, err := db.Query(q)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			page(w, "SQL error: "+err.Error())
			return
		}
		defer rows.Close()
		out := ""
		for rows.Next() {
			var n string
			_ = rows.Scan(&n)
			out += "<p>" + n + "</p>"
		}
		page(w, out)
	})
	http.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		page(w, "<p>Results for "+r.URL.Query().Get("q")+"</p>") // the hole
	})
	http.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		b, err := os.ReadFile(files + "/" + r.URL.Query().Get("name")) // the hole
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(b)
	})
	http.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		out, _ := exec.Command("sh", "-c", "echo pinging "+r.URL.Query().Get("host")).CombinedOutput() // the hole
		page(w, "<pre>"+string(out)+"</pre>")
	})
	http.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound) // the hole
	})
	log.Fatal(http.ListenAndServe(":80", nil))
}
