// Command vuln-app is a deliberately vulnerable web app for the deep and ultra sweep tests. It only ever runs inside
// the mirror's internal network. Every page is linked from / so crawlers find it:
//
//	/item?id=1          SQL injection (the id is pasted into the query)
//	/search?q=shoes     reflected XSS (q is written back unescaped)
//	/file?name=a.txt    path traversal (name is joined to the folder unchecked)
//	/ping?host=app      command injection (host is passed to a shell)
//	/go?to=/            open redirect (to is followed wherever it points)
//	POST /login user    SQL injection in a form field (user is pasted into the query)
//	POST /note msg      reflected XSS in a form field (msg is written back unescaped)
//	/archive?year=2020  reflected XSS seven links deep (/docs, /docs/1 ... /docs/5): only a check that crawls on
//	                    from what it found reaches it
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
	"strconv"
	"strings"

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
<li><a href="/go?to=/">home</a></li>
<li><a href="/docs">docs</a></li></ul>
<form action="/search" method="get"><input name="q"><input type="submit"></form>
<form action="/login" method="post"><input name="user"><input name="pass" type="password"><input type="submit"></form>
<form action="/note" method="post"><textarea name="msg"></textarea><input type="submit"></form>`)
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
	http.HandleFunc("/docs", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<a href="/docs/1">part 1</a>`)
	})
	http.HandleFunc("/docs/", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/docs/"))
		switch {
		case err != nil || n < 1 || n > 5:
			http.NotFound(w, r)
		case n < 5:
			page(w, fmt.Sprintf(`<a href="/docs/%d">part %d</a>`, n+1, n+1))
		default:
			page(w, `<a href="/archive?year=2020">archive</a>`)
		}
	})
	http.HandleFunc("/archive", func(w http.ResponseWriter, r *http.Request) {
		page(w, "<p>Archive for "+r.URL.Query().Get("year")+"</p>") // the hole
	})
	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		q := "SELECT id FROM users WHERE name = '" + r.PostFormValue("user") + "' AND password = '" +
			r.PostFormValue("pass") + "'" // the hole
		rows, err := db.Query(q)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			page(w, "SQL error: "+err.Error())
			return
		}
		defer rows.Close()
		if rows.Next() {
			page(w, "<p>Welcome back</p>")
			return
		}
		page(w, "<p>Wrong name or password</p>")
	})
	http.HandleFunc("/note", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		page(w, "<p>Saved: "+r.PostFormValue("msg")+"</p>") // the hole
	})
	http.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound) // the hole
	})
	log.Fatal(http.ListenAndServe(":80", nil))
}
