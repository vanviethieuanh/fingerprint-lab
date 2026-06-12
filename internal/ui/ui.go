package ui

import (
	"embed"
	"html/template"
	"io/fs"
	"net/http"
)

//go:embed templates/*.html static/*
var files embed.FS

func Templates() (*template.Template, error) {
	return template.ParseFS(files, "templates/*.html")
}

func StaticHandler() (http.Handler, error) {
	staticFS, err := fs.Sub(files, "static")
	if err != nil {
		return nil, err
	}
	return http.FileServer(http.FS(staticFS)), nil
}
