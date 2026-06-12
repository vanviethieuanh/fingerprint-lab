package ui

import (
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"time"
)

//go:embed templates/*.html static/*
var files embed.FS

func Templates() (*template.Template, error) {
	funcs := template.FuncMap{
		"localTime": localTime,
	}
	return template.New("ui").Funcs(funcs).ParseFS(files, "templates/*.html")
}

func StaticHandler() (http.Handler, error) {
	staticFS, err := fs.Sub(files, "static")
	if err != nil {
		return nil, err
	}
	return http.FileServer(http.FS(staticFS)), nil
}

func localTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format("Jan 2, 2006 15:04 MST")
}
